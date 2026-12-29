import * as dgram from "dgram";
import { afterEach, describe, expect, it } from "vitest";
import { CoapClient } from "./CoapClient.js";
import { Message, MessageCodes, MessageType } from "./Message.js";
import { BinaryOption, BlockOption, findOption, Option, Options } from "./Option.js";

function makeETag(value: string): BinaryOption {
	return new BinaryOption(4, "ETag", true, 1, 8, Buffer.from(value));
}

function buildResponse(
	type: MessageType,
	messageId: number,
	token: Buffer,
	options: Option[],
	payload: Buffer,
): Buffer {
	return new Message(1, type, MessageCodes.success.content, messageId, token, options, payload).serialize();
}

function createServer(
	handler: (msg: Message, rinfo: dgram.RemoteInfo, send: (buf: Buffer) => void) => void,
): Promise<{
	port: number;
	close: () => Promise<void>;
	sendRaw: (buf: Buffer, rinfo: dgram.RemoteInfo) => void;
}> {
	return new Promise((resolve, reject) => {
		const socket = dgram.createSocket("udp4");
		socket.on("message", (buf, rinfo) => {
			const parsed = Message.parse(buf);
			handler(parsed, rinfo, out => socket.send(out, rinfo.port, rinfo.address));
		});
		socket.once("error", reject);
		socket.bind(0, "127.0.0.1", () => {
			const addr = socket.address();
			const port = typeof addr === "string" ? 0 : addr.port;
			resolve({
				port,
				sendRaw: (buf, rinfo) => socket.send(buf, rinfo.port, rinfo.address),
				close: () =>
					new Promise(done => {
						socket.close(() => done());
					}),
			});
		});
	});
}

describe("CoapClient Block2 RFC 7959 validation =>", () => {
	let closeServer: (() => Promise<void>) | undefined;

	afterEach(async () => {
		CoapClient.reset();
		if (closeServer) {
			await closeServer();
			closeServer = undefined;
		}
	});

	it("concatenates multi-block ACK responses in order and resolves once", async () => {
		const chunks = [Buffer.alloc(16, 0x61), Buffer.alloc(16, 0x62), Buffer.from("end!")];
		const requestedBlocks: Array<{ num: number; size: number }> = [];

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (block2) requestedBlocks.push({ num: block2.blockNumber, size: block2.blockSize });
			const isLast = num === chunks.length - 1;
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[makeETag("v1"), Options.Block2(num, isLast, 16)],
					chunks[num],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/test`, "get");
		expect(resp.payload).toEqual(Buffer.concat(chunks));
		expect(requestedBlocks).toEqual([
			{ num: 1, size: 16 },
			{ num: 2, size: 16 },
		]);
	});

	it("acknowledges every confirmable (CON) intermediate and final block", async () => {
		const chunks = [Buffer.alloc(16, 0x41), Buffer.alloc(16, 0x42), Buffer.from("fin")];
		const ackedMsgIds: number[] = [];
		let serverMsgId = 100;

		const srv = await createServer((msg, _rinfo, send) => {
			if (msg.code.isEmpty() && msg.type === MessageType.ACK) {
				ackedMsgIds.push(msg.messageId);
				return;
			}
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			const isLast = num === chunks.length - 1;
			// Empty ACK for request, then separate CON response block
			send(new Message(1, MessageType.ACK, MessageCodes.empty, msg.messageId, Buffer.alloc(0), [], Buffer.alloc(0)).serialize());
			const blockMsgId = ++serverMsgId;
			send(
				buildResponse(
					MessageType.CON,
					blockMsgId,
					msg.token,
					[Options.Block2(num, isLast, 16)],
					chunks[num],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/con`, "get");
		expect(resp.payload).toEqual(Buffer.concat(chunks));
		// Wait briefly for the final UDP ACK packet to reach the loopback server
		await new Promise(resolve => setTimeout(resolve, 30));
		expect(ackedMsgIds).toEqual([101, 102, 103]);
	});

	it("uses the server-negotiated smaller blockSize on subsequent Block2 requests", async () => {
		const chunks = [Buffer.alloc(16, 0x31), Buffer.alloc(16, 0x32), Buffer.from("ok")];
		const requestedBlocks: Array<{ num: number; size: number; isLast: boolean }> = [];

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			if (block2) {
				requestedBlocks.push({
					num: block2.blockNumber,
					size: block2.blockSize,
					isLast: block2.isLastBlock,
				});
			}
			const num = block2 ? block2.blockNumber : 0;
			const isLast = num === chunks.length - 1;
			// Server negotiates down to 16 even though client preferred 64
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[Options.Block2(num, isLast, 16)],
					chunks[num],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/neg`, "get", undefined, {
			preferredBlockSize: 64,
		});
		expect(resp.payload).toEqual(Buffer.concat(chunks));
		expect(requestedBlocks).toEqual([
			{ num: 0, size: 64, isLast: true },
			{ num: 1, size: 16, isLast: true },
			{ num: 2, size: 16, isLast: true },
		]);
	});

	it("recovers via block 0 when the initial block has a nonzero byteOffset (even if marked last)", async () => {
		const full = [Buffer.alloc(16, 0x70), Buffer.from("done")];
		let sentBadInitial = false;
		const requestedBlockNums: number[] = [];

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (block2) requestedBlockNums.push(block2.blockNumber);
			if (!sentBadInitial) {
				sentBadInitial = true;
				// Unexpected final block at offset 16
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[Options.Block2(1, true, 16)],
						Buffer.from("stale-tail"),
					),
				);
				return;
			}
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[Options.Block2(num, num === full.length - 1, 16)],
					full[num],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/bad-init`, "get");
		expect(resp.payload).toEqual(Buffer.concat(full));
		expect(requestedBlockNums).toEqual([0, 1]);
	});

	it("ignores duplicate/outdated CON blocks (including duplicate block 0) while still ACKing them", async () => {
		const chunks = [Buffer.alloc(16, 0x61), Buffer.from("z")];
		const ackedMsgIds: number[] = [];
		let sentDup = false;

		const srv = await createServer((msg, _rinfo, send) => {
			if (msg.code.isEmpty() && msg.type === MessageType.ACK) {
				ackedMsgIds.push(msg.messageId);
				return;
			}
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (num === 0) {
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[makeETag("e1"), Options.Block2(0, false, 16)],
						chunks[0],
					),
				);
				return;
			}
			if (num === 1 && !sentDup) {
				sentDup = true;
				// Deliver an outdated duplicate CON block 0 first, then the valid block 1
				send(
					buildResponse(
						MessageType.CON,
						500,
						msg.token,
						[makeETag("e1"), Options.Block2(0, false, 16)],
						Buffer.alloc(16, 0x58),
					),
				);
				setTimeout(() => {
					send(
						buildResponse(
							MessageType.ACK,
							msg.messageId,
							msg.token,
							[makeETag("e1"), Options.Block2(1, true, 16)],
							chunks[1],
						),
					);
				}, 30);
			}
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/dup`, "get");
		expect(resp.payload).toEqual(Buffer.concat(chunks));
		expect(ackedMsgIds).toContain(500);
	});

	it("restarts from block 0 when a skipped/gapped block arrives (even if marked last)", async () => {
		const chunks = [Buffer.alloc(16, 0x41), Buffer.alloc(16, 0x42), Buffer.from("ok")];
		let sentGap = false;
		const reqBlocks: number[] = [];

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (block2) reqBlocks.push(block2.blockNumber);
			if (num === 1 && !sentGap) {
				sentGap = true;
				// Skip block 1 and send block 2 marked as last
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[makeETag("g1"), Options.Block2(2, true, 16)],
						Buffer.from("bad"),
					),
				);
				return;
			}
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[makeETag("g1"), Options.Block2(num, num === chunks.length - 1, 16)],
					chunks[num],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/gap`, "get");
		expect(resp.payload).toEqual(Buffer.concat(chunks));
		expect(reqBlocks).toEqual([1, 0, 1, 2]);
	});

	it("restarts cleanly from block 0 with a single Block2 option when ETag changes at offset > 0", async () => {
		const v2 = [Buffer.alloc(16, 0x32), Buffer.from("v2")];
		let changed = false;
		const block2CountsOnRestart: number[] = [];

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2Opts = msg.options.filter(o => o.name === "Block2") as BlockOption[];
			const block2 = block2Opts[0];
			const num = block2 ? block2.blockNumber : 0;
			if (changed && num === 0) {
				block2CountsOnRestart.push(block2Opts.length);
			}
			if (!changed) {
				if (num === 0) {
					send(
						buildResponse(
							MessageType.ACK,
							msg.messageId,
							msg.token,
							[makeETag("v1"), Options.Block2(0, false, 16)],
							Buffer.alloc(16, 0x31),
						),
					);
					return;
				}
				// Change ETag on block 1
				changed = true;
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[makeETag("v2"), Options.Block2(1, true, 16)],
						Buffer.from("stale-v2"),
					),
				);
				return;
			}
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[makeETag("v2"), Options.Block2(num, num === v2.length - 1, 16)],
					v2[num],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/etag`, "get");
		expect(resp.payload).toEqual(Buffer.concat(v2));
		expect(block2CountsOnRestart).toEqual([1]);
	});

	it("discards old payload when a new ETag arrives at byteOffset 0 (including one-sided ETag)", async () => {
		let sentNew = false;

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (num === 0) {
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[makeETag("old"), Options.Block2(0, false, 16)],
						Buffer.alloc(16, 0x4f),
					),
				);
				return;
			}
			if (!sentNew) {
				sentNew = true;
				// Missing ETag at byteOffset 0 marked as last -> must replace old buffer, not concat
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[Options.Block2(0, true, 16)],
						Buffer.from("fresh-only"),
					),
				);
			}
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/etag-zero`, "get");
		expect(resp.payload).toEqual(Buffer.from("fresh-only"));
	});

	it("does not cancel block 1 retransmission when a stale ACK carries block 0 messageId", async () => {
		const chunks = [Buffer.alloc(16, 0x61), Buffer.from("final")];
		let block0MsgId = 0;
		let block1Attempts = 0;

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (num === 0) {
				block0MsgId = msg.messageId;
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[makeETag("m1"), Options.Block2(0, false, 16)],
						chunks[0],
					),
				);
				return;
			}
			block1Attempts++;
			if (block1Attempts === 1) {
				// Send a stale ACK with block 0's messageId and same token
				send(
					buildResponse(
						MessageType.ACK,
						block0MsgId,
						msg.token,
						[makeETag("m1"), Options.Block2(0, false, 16)],
						chunks[0],
					),
				);
				return;
			}
			// Second attempt is the retransmission -> answer it
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[makeETag("m1"), Options.Block2(1, true, 16)],
					chunks[1],
				),
			);
		});
		closeServer = srv.close;

		const resp = await CoapClient.request(`coap://127.0.0.1:${srv.port}/stale-ack`, "get");
		expect(resp.payload).toEqual(Buffer.concat(chunks));
		expect(block1Attempts).toBe(2);
	}, 10000);

	it("fails cleanly after exceeding the block restart budget", async () => {
		let version = 0;
		let requests = 0;

		const srv = await createServer((msg, _rinfo, send) => {
			if (!msg.code.isRequest()) return;
			requests++;
			const block2 = findOption(msg.options, "Block2") as BlockOption | undefined;
			const num = block2 ? block2.blockNumber : 0;
			if (num === 0) {
				send(
					buildResponse(
						MessageType.ACK,
						msg.messageId,
						msg.token,
						[makeETag(`v${++version}`), Options.Block2(0, false, 16)],
						Buffer.alloc(16, 0x30),
					),
				);
				return;
			}
			send(
				buildResponse(
					MessageType.ACK,
					msg.messageId,
					msg.token,
					[makeETag(`v${++version}`), Options.Block2(1, true, 16)],
					Buffer.from("x"),
				),
			);
		});
		closeServer = srv.close;

		await expect(
			CoapClient.request(`coap://127.0.0.1:${srv.port}/loop`, "get"),
		).rejects.toThrow(/resource ETag changed/);
		// Initial block 0 + 5 restarts (each requesting block 1 then restarting at block 0)
		expect(requests).toBe(12);
	});
});
