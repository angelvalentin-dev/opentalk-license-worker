export interface Asn1Node {
  tagClass: number; // 0 = universal, 1 = application, 2 = context-specific, 3 = private
  constructed: boolean;
  tagNumber: number;
  headerLength: number;
  start: number;
  end: number;
  valueStart: number;
  valueEnd: number;
  bytes: Uint8Array; // full TLV slice
  value: Uint8Array; // content slice
}

export function parseAsn1Node(data: Uint8Array, offset = 0, limit = data.length): Asn1Node {
  if (offset < 0 || offset >= limit || limit > data.length) {
    throw new Error("ASN.1 offset out of bounds");
  }
  const first = data[offset];
  const tagClass = (first >> 6) & 0x03;
  const constructed = (first & 0x20) !== 0;
  let tagNumber = first & 0x1f;
  let pos = offset + 1;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let count = 0;
    while (true) {
      if (pos >= limit || count > 4) {
        throw new Error("ASN.1 invalid high-tag-number encoding");
      }
      const b = data[pos++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      count++;
      if ((b & 0x80) === 0) break;
    }
  }

  if (pos >= limit) {
    throw new Error("ASN.1 truncated length");
  }
  const lenByte = data[pos++];
  let length = 0;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > limit) {
      throw new Error("ASN.1 invalid length encoding");
    }
    for (let i = 0; i < numOctets; i++) {
      length = (length << 8) | data[pos++];
    }
  }

  const valueStart = pos;
  const valueEnd = valueStart + length;
  if (valueEnd > limit || length < 0) {
    throw new Error("ASN.1 length exceeds buffer");
  }

  return {
    tagClass,
    constructed,
    tagNumber,
    headerLength: valueStart - offset,
    start: offset,
    end: valueEnd,
    valueStart,
    valueEnd,
    bytes: data.subarray(offset, valueEnd),
    value: data.subarray(valueStart, valueEnd),
  };
}

export function parseAsn1Children(node: Asn1Node): Asn1Node[] {
  const children: Asn1Node[] = [];
  const buf = node.value;
  let pos = 0;
  while (pos < buf.length) {
    const child = parseAsn1Node(buf, pos, buf.length);
    children.push(child);
    pos = child.end;
  }
  return children;
}

export function decodeOid(value: Uint8Array): string {
  if (value.length === 0) throw new Error("Empty OID");
  const first = value[0];
  const parts: number[] = [Math.floor(first / 40), first % 40];
  let current = 0;
  for (let i = 1; i < value.length; i++) {
    const b = value[i];
    current = current * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(current);
      current = 0;
    }
  }
  return parts.join(".");
}

export function decodeAsn1IntegerBigInt(value: Uint8Array): bigint {
  if (value.length === 0) throw new Error("Empty ASN.1 INTEGER");
  let result = 0n;
  for (const b of value) {
    result = (result << 8n) | BigInt(b);
  }
  return result;
}

export function decodeAsn1Int(value: Uint8Array): number {
  const big = decodeAsn1IntegerBigInt(value);
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("ASN.1 integer overflow");
  }
  return Number(big);
}

export function decodeAsn1BitString(node: Asn1Node): Uint8Array {
  if (node.tagClass !== 0 || node.tagNumber !== 3 || node.value.length < 1) {
    throw new Error("Expected ASN.1 BIT STRING");
  }
  const unusedBits = node.value[0];
  if (unusedBits !== 0) {
    throw new Error("Unsupported non-zero unused bits in BIT STRING");
  }
  return node.value.subarray(1);
}

export function decodeAsn1Time(node: Asn1Node): number {
  const text = new TextDecoder().decode(node.value);
  if (node.tagClass === 0 && node.tagNumber === 23) {
    // UTCTime: YYMMDDHHMMSSZ
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (!m) throw new Error(`Invalid UTCTime: ${text}`);
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  if (node.tagClass === 0 && node.tagNumber === 24) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (!m) throw new Error(`Invalid GeneralizedTime: ${text}`);
    return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  throw new Error(`Unexpected ASN.1 time tag ${node.tagNumber}`);
}

export function encodeAsn1Length(length: number): Uint8Array {
  if (length < 0x80) return new Uint8Array([length]);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

export function encodeAsn1Tag(tag: number, content: Uint8Array): Uint8Array {
  const len = encodeAsn1Length(content.length);
  const out = new Uint8Array(1 + len.length + content.length);
  out[0] = tag;
  out.set(len, 1);
  out.set(content, 1 + len.length);
  return out;
}

export function encodeAsn1IntegerUnsigned(raw: Uint8Array): Uint8Array {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start++;
  const trimmed = raw.subarray(start);
  const needsLeadingZero = (trimmed[0] & 0x80) !== 0;
  const content = needsLeadingZero ? new Uint8Array(trimmed.length + 1) : new Uint8Array(trimmed.length);
  if (needsLeadingZero) {
    content[0] = 0;
    content.set(trimmed, 1);
  } else {
    content.set(trimmed, 0);
  }
  return encodeAsn1Tag(0x02, content);
}

export function encodeAsn1Sequence(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const body = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    body.set(p, offset);
    offset += p.length;
  }
  return encodeAsn1Tag(0x30, body);
}
