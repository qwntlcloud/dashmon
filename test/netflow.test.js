const test = require('node:test');
const assert = require('node:assert/strict');
const { createDecoder } = require('../netflow');

function header(sourceId = 1) {
  const packet = Buffer.alloc(20);
  packet.writeUInt16BE(9, 0);
  packet.writeUInt32BE(1700000000, 8);
  packet.writeUInt32BE(sourceId, 16);
  return packet;
}

function set(id, body) {
  const flowset = Buffer.alloc(4 + body.length);
  flowset.writeUInt16BE(id, 0);
  flowset.writeUInt16BE(flowset.length, 2);
  body.copy(flowset, 4);
  return flowset;
}

function template(templateId = 256) {
  const fields = [
    [8, 4], [12, 4], [7, 2], [11, 2], [4, 1], [1, 4], [2, 4], [16, 2]
  ];
  const body = Buffer.alloc(4 + fields.length * 4);
  body.writeUInt16BE(templateId, 0);
  body.writeUInt16BE(fields.length, 2);
  fields.forEach(([type, length], i) => {
    body.writeUInt16BE(type, 4 + i * 4);
    body.writeUInt16BE(length, 6 + i * 4);
  });
  return set(0, body);
}

function data(templateId = 256) {
  const body = Buffer.from([
    192, 0, 2, 10, 198, 51, 100, 8,
    0x1f, 0x90, 0x00, 0x50, 6,
    0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x05,
    0x00, 0x2a
  ]);
  return set(templateId, body);
}

test('decodes v9 template and records, including counters and source AS', () => {
  const decode = createDecoder();
  assert.deepEqual(decode(Buffer.concat([header(), template()]), '192.0.2.1'), []);
  assert.deepEqual(decode(Buffer.concat([header(), data()]), '192.0.2.1'), [{
    src: '192.0.2.10',
    dst: '198.51.100.8',
    srcPort: 8080,
    dstPort: 80,
    protocol: 6,
    bytes: 1000,
    packets: 5,
    srcAs: 42,
    dstAs: null,
    inputIf: null,
    outputIf: null
  }]);
});

test('keeps templates isolated by exporter and source ID', () => {
  const decode = createDecoder();
  decode(Buffer.concat([header(), template()]), '192.0.2.1');
  assert.deepEqual(decode(Buffer.concat([header(2), data()]), '192.0.2.1'), []);
  assert.deepEqual(decode(Buffer.concat([header(), data()]), '192.0.2.2'), []);
});

test('rejects malformed packets and flowset lengths', () => {
  const decode = createDecoder();
  assert.throws(() => decode(Buffer.from([0, 9]), '192.0.2.1'), /Invalid NetFlow/);
  const packet = Buffer.concat([header(), Buffer.from([0, 0, 0, 3])]);
  assert.throws(() => decode(packet, '192.0.2.1'), /flowset length/);
});
