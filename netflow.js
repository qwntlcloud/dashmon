const FIELD = {
  IN_BYTES: 1,
  IN_PKTS: 2,
  PROTOCOL: 4,
  L4_SRC_PORT: 7,
  IPV4_SRC_ADDR: 8,
  INPUT_SNMP: 10,
  L4_DST_PORT: 11,
  IPV4_DST_ADDR: 12,
  OUTPUT_SNMP: 14,
  SRC_AS: 16,
  DST_AS: 17,
  IPV6_SRC_ADDR: 27,
  IPV6_DST_ADDR: 28,
  OUT_BYTES: 23,
  OUT_PKTS: 24
};

function readNumber(buffer) {
  if (!buffer.length || buffer.length > 8) return null;
  return Number(BigInt('0x' + buffer.toString('hex')));
}

function ipv4(buffer) {
  return [...buffer].join('.');
}

function ipv6(buffer) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(buffer.readUInt16BE(i).toString(16));
  return groups.join(':');
}

function decodeRecord(buffer, fields) {
  const values = {};
  let offset = 0;
  for (const field of fields) {
    const bytes = buffer.subarray(offset, offset + field.length);
    offset += field.length;
    if ([FIELD.IPV4_SRC_ADDR, FIELD.IPV4_DST_ADDR].includes(field.type) && field.length === 4) {
      values[field.type] = ipv4(bytes);
    } else if ([FIELD.IPV6_SRC_ADDR, FIELD.IPV6_DST_ADDR].includes(field.type) && field.length === 16) {
      values[field.type] = ipv6(bytes);
    } else {
      values[field.type] = readNumber(bytes);
    }
  }
  const src = values[FIELD.IPV4_SRC_ADDR] || values[FIELD.IPV6_SRC_ADDR];
  const dst = values[FIELD.IPV4_DST_ADDR] || values[FIELD.IPV6_DST_ADDR];
  if (!src || !dst) return null;
  return {
    src,
    dst,
    srcPort: values[FIELD.L4_SRC_PORT] ?? null,
    dstPort: values[FIELD.L4_DST_PORT] ?? null,
    protocol: values[FIELD.PROTOCOL] ?? null,
    bytes: values[FIELD.IN_BYTES] ?? values[FIELD.OUT_BYTES] ?? 0,
    packets: values[FIELD.IN_PKTS] ?? values[FIELD.OUT_PKTS] ?? 0,
    srcAs: values[FIELD.SRC_AS] ?? null,
    dstAs: values[FIELD.DST_AS] ?? null,
    inputIf: values[FIELD.INPUT_SNMP] ?? null,
    outputIf: values[FIELD.OUTPUT_SNMP] ?? null
  };
}

function createDecoder({ maxTemplates = 10000, templateTtlMs = 30 * 60 * 1000 } = {}) {
  const templates = new Map();
  return function decodeNetflowV9(packet, exporter) {
    if (!Buffer.isBuffer(packet) || packet.length < 20 || packet.readUInt16BE(0) !== 9) {
      throw new Error('Invalid NetFlow v9 packet');
    }
    const sourceId = packet.readUInt32BE(16);
    const now = Date.now();
    const prefix = `${exporter}/${sourceId}/`;
    const records = [];
    let offset = 20;

    for (const [key, value] of templates) {
      if (now - value.updatedAt > templateTtlMs) templates.delete(key);
    }

    while (offset + 4 <= packet.length) {
      const setId = packet.readUInt16BE(offset);
      const length = packet.readUInt16BE(offset + 2);
      if (length < 4 || offset + length > packet.length) throw new Error('Invalid NetFlow v9 flowset length');
      let cursor = offset + 4;
      const end = offset + length;

      if (setId === 0) {
        while (cursor + 4 <= end) {
          const templateId = packet.readUInt16BE(cursor);
          const fieldCount = packet.readUInt16BE(cursor + 2);
          cursor += 4;
          if (fieldCount === 0) {
            templates.delete(prefix + templateId);
            continue;
          }
          if (fieldCount > 256 || cursor + fieldCount * 4 > end) throw new Error('Invalid NetFlow v9 template');
          const fields = [];
          let recordLength = 0;
          for (let i = 0; i < fieldCount; i++) {
            if (cursor + 4 > end) throw new Error('Invalid NetFlow v9 template field');
            const rawType = packet.readUInt16BE(cursor);
            const type = rawType & 0x7fff;
            const fieldLength = packet.readUInt16BE(cursor + 2);
            cursor += 4;
            if (!fieldLength || fieldLength === 65535) throw new Error('Unsupported NetFlow v9 field length');
            if (rawType & 0x8000) {
              if (cursor + 4 > end) throw new Error('Invalid NetFlow v9 enterprise field');
              cursor += 4;
            }
            fields.push({ type, length: fieldLength });
            recordLength += fieldLength;
          }
          const key = prefix + templateId;
          if (!templates.has(key) && templates.size >= maxTemplates) templates.delete(templates.keys().next().value);
          templates.set(key, { fields, recordLength, updatedAt: now });
        }
      } else if (setId >= 256) {
        const key = prefix + setId;
        const template = templates.get(key);
        if (template) {
          templates.set(key, { ...template, updatedAt: now });
          while (cursor + template.recordLength <= end) {
            const record = decodeRecord(packet.subarray(cursor, cursor + template.recordLength), template.fields);
            if (record) records.push(record);
            cursor += template.recordLength;
          }
          const padding = packet.subarray(cursor, end);
          if (padding.length > 3 || padding.some(byte => byte !== 0)) throw new Error('Incomplete NetFlow v9 data record');
        }
      }
      offset = end;
    }
    if (offset !== packet.length) throw new Error('Truncated NetFlow v9 flowset header');
    return records;
  };
}

module.exports = { createDecoder };
