"""Experimental EMnet 4.1.4.2 file transport, reconstructed from an owned receiver.

No vendor executables or account credentials are required by this module.
Packet framing is validated separately against the original x86 parser.
Inbox/Weather acceptance and native EAS/TTS playback were verified on the unit.
Direct delivery is provided by the EMnet Direct application.
"""
from __future__ import annotations
import argparse
import json
import pathlib
import secrets
import socket
import struct
import time
import zlib

MAGIC = 0x04A2ADB0
GROUP = '224.7.7.7'
PORT = 7770
MAX_PAYLOAD = 927
HEADER = struct.Struct('<BIh28sIB')

def fixed(value: str, size: int) -> bytes:
    raw = value.encode('ascii')
    if len(raw) >= size or b'\0' in raw:
        raise ValueError(f'Field must contain fewer than {size} ASCII bytes')
    return raw.ljust(size, b'\0')

def crypt_payload(data: bytes, seed: int) -> bytes:
    """Symmetric legacy file transformation; seed is stored in the file."""
    out = bytearray()
    for byte in data:
        while True:
            seed = (seed * 214013 + 2531011) & 0xffffffff
            key = (seed >> 16) & 255
            if key:
                break
        out.append(byte ^ key)
    return bytes(out)

def decode_file(data: bytes) -> bytes:
    if len(data) < 4:
        raise ValueError('Missing file seed')
    return crypt_payload(data[4:], struct.unpack_from('<I', data)[0])

def encode_file(data: bytes, seed: int | None = None) -> bytes:
    seed = secrets.randbits(32) if seed is None else seed
    return struct.pack('<I', seed) + crypt_payload(data, seed)

def file_packets(data: bytes, filename: str, sender: str = 'BENCH.LOCAL',
                 chunk_size: int = MAX_PAYLOAD) -> list[bytes]:
    if not filename or any(c in filename for c in '/\\:') or filename in ('.', '..'):
        raise ValueError('A simple basename is required')
    if not 1 <= chunk_size <= MAX_PAYLOAD:
        raise ValueError('Invalid chunk size')
    name = fixed(filename, 28)
    source = fixed(sender, 33)
    chunks = [data[i:i+chunk_size] for i in range(0,len(data),chunk_size)] or [b'']
    return [HEADER.pack(0, MAGIC, len(chunk), name, index+1,
                        int(index == len(chunks)-1)) + chunk + source
            for index,chunk in enumerate(chunks)]

def parse_packet(packet: bytes) -> dict:
    if len(packet) < 73:
        raise ValueError('Truncated packet')
    kind, magic, length, name, index, last = HEADER.unpack_from(packet)
    if kind != 0 or magic != MAGIC or not 0 <= length <= MAX_PAYLOAD:
        raise ValueError('Invalid file packet header')
    if len(packet) != 73+length or not index or last not in (0,1):
        raise ValueError('Invalid file packet length, index, or final flag')
    return dict(filename=name.split(b'\0',1)[0].decode('ascii'), index=index,
                last=bool(last), data=packet[40:40+length],
                sender=packet[40+length:].split(b'\0',1)[0].decode('ascii'))

def send_packets(packets: list[bytes], interface: str, destination: str = GROUP,
                 port: int = PORT) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((interface,0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                        socket.inet_aton(interface))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        for packet in packets:
            sock.sendto(packet,(destination,port))
            time.sleep(0.02)

def inspect_message(data: bytes) -> dict:
    raw = decode_file(data)
    if len(raw)<392:
        raise ValueError('Truncated message record')
    text = lambda offset,size: raw[offset:offset+size].split(b'\0',1)[0].decode('cp1252',errors='replace')
    return dict(record_bytes=392, priority=raw[0], message_id=struct.unpack_from('<I',raw,4)[0],
                sender=text(9,33), subject=text(0x6d,81),
                recipient_count=struct.unpack_from('<I',raw,0xe4)[0],
                attachment_count=struct.unpack_from('<I',raw,0xe8)[0],
                has_tts_text=bool(struct.unpack_from('<I',raw,0x144)[0]),
                decoded_bytes=len(raw))

STRING_FIELDS=(0x154,0x10c,0x110,0x114,0x134,0x138,0x13c,0x140,
               0x144,0x148,0x14c,0x150)

def read_message(data: bytes) -> dict:
    """Read the 392-byte record layout used by this installation.

    Polygon and DA-page payloads are deliberately unsupported.
    """
    raw=decode_file(data)
    if len(raw)<392:raise ValueError('Truncated message')
    header=raw[:392];offset=392
    get=lambda pos:struct.unpack_from('<I',header,pos)[0]
    if get(0x170) or get(0xfc):raise ValueError('Unsupported polygon/DA-page data')
    def take():
        nonlocal offset
        if offset+4>len(raw):raise ValueError('Truncated length')
        size=struct.unpack_from('<I',raw,offset)[0];offset+=4
        if offset+size>len(raw):raise ValueError('Truncated payload')
        out=raw[offset:offset+size];offset+=size
        return out
    def text():
        value=take()
        if not value.endswith(b'\0'):raise ValueError('Unterminated string')
        return value[:-1].decode('cp1252')
    body=text() if get(0x178) else ''
    recipients=[text() for _ in range(get(0xe4))]
    strings={pos:text() for pos in STRING_FIELDS if get(pos)}
    names=[text() for _ in range(get(0xe8))]
    attachments=[]
    for name in names:
        blob=take()
        if name.endswith('.ezp'):
            expected=struct.unpack_from('<I',blob)[0]
            payload=zlib.decompress(blob[4:])
            if len(payload)!=expected:raise ValueError('Attachment size mismatch')
        else:payload=blob
        attachments.append((name,payload))
    if offset!=len(raw):raise ValueError('Unparsed trailing message bytes')
    return dict(header=header,body=body,recipients=recipients,strings=strings,attachments=attachments)

def write_message(header: bytes, body: str, recipients: list[str],
                  strings: dict[int,str], attachments: list[tuple[str,bytes]]) -> bytes:
    header=bytearray(header)
    put=lambda offset,value:struct.pack_into('<I',header,offset,value)
    put(0xe4,len(recipients));put(0xe8,len(attachments));put(0x178,int(bool(body)))
    for pos in STRING_FIELDS:put(pos,int(bool(strings.get(pos))))
    put(0x17c,int(bool(recipients)));put(0x180,int(bool(attachments)))
    def text(value):
        if '\0' in value:raise ValueError('NUL in string')
        encoded=value.encode('cp1252',errors='replace')+b'\0'
        return struct.pack('<I',len(encoded))+encoded
    parts=[bytes(header)]
    if body:parts.append(text(body))
    parts.extend(text(value) for value in recipients)
    parts.extend(text(strings[pos]) for pos in STRING_FIELDS if strings.get(pos))
    parts.extend(text(name) for name,payload in attachments)
    for name,payload in attachments:
        blob=struct.pack('<I',len(payload))+zlib.compress(payload) if name.endswith('.ezp') else payload
        parts.append(struct.pack('<I',len(blob))+blob)
    return encode_file(b''.join(parts))

def make_bench_message(folder: str, message_id: int, recipient: str) -> bytes:
    """Build an ordinary message; Inbox/Weather routing was validated live."""
    if folder not in ('inbox','weather') or not 1 <= message_id < 0x7fffffff:
        raise ValueError('Invalid folder or message ID')
    header=bytearray(392)
    put=lambda offset,value: struct.pack_into('<I',header,offset,value)
    put(0,3);put(4,message_id);header[8]=1
    sender='IPAWSCAP' if folder=='inbox' else 'WX.LOCAL'
    header[9:42]=fixed(sender,33)
    header[42:75]=fixed('0:00000000000000000',33)
    header[92:109]=fixed('Local CAP Bridge',17)
    header[109:190]=fixed('BENCH TEST - '+folder.upper(),81)
    now=int(time.time())
    for offset in (0xc0,0xc4,0xc8,0xcc):put(offset,now)
    put(0xd0,now+3600);put(0xd4,message_id);put(0xd8,1)
    put(0xe4,1)
    for offset in (0xec,0xf0,0xf4):put(offset,0xffffffff)
    put(0x178,1);put(0x154,1);put(0x144,1)
    text=f'LOCAL BENCH TEST ONLY. This verifies delivery to the {folder} folder. No emergency or public warning is being issued.'
    def string(value):
        raw=value.encode('cp1252')+b'\0'
        return struct.pack('<I',len(raw))+raw
    # Native ReadMessage order: body, recipients, language, TTS text.
    payload=header+string(text)+string(recipient)+string('en-US')+string(text)
    return encode_file(payload)

