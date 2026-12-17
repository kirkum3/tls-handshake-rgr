import os
import json
import struct
import hmac
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


async def send_msg(writer, msg_type, data):
    body = json.dumps({'type': msg_type, **data}).encode()
    writer.write(struct.pack('>I', len(body)) + body)
    await writer.drain()
    return body


async def recv_msg(reader):
    head = await reader.readexactly(4)
    (length,) = struct.unpack('>I', head)
    body = await reader.readexactly(length)
    return json.loads(body), body


def p_hash(secret, seed, size):
    out = b''
    a = seed
    while len(out) < size:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:size]


def prf(secret, label, seed, size):
    return p_hash(secret, label.encode() + seed, size)


def make_keys(premaster, client_random, server_random):
    master = prf(premaster, 'master secret', client_random + server_random, 48)
    block = prf(master, 'key expansion', server_random + client_random, 96)
    return master, {
        'client_mac': block[0:32],
        'server_mac': block[32:64],
        'client_key': block[64:80],
        'server_key': block[80:96],
    }


def finished_data(master, label, transcript):
    return prf(master, label, hashlib.sha256(transcript).digest(), 12)


class Channel:
    def __init__(self, keys, side):
        me, other = ('client', 'server') if side == 'client' else ('server', 'client')
        self.enc_key = keys[me + '_key']
        self.enc_mac = keys[me + '_mac']
        self.dec_key = keys[other + '_key']
        self.dec_mac = keys[other + '_mac']
        self.send_seq = 0
        self.recv_seq = 0

    def seal(self, plaintext):
        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        data = padder.update(plaintext) + padder.finalize()
        enc = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv)).encryptor()
        ct = iv + enc.update(data) + enc.finalize()
        mac = hmac.new(self.enc_mac, struct.pack('>Q', self.send_seq) + ct, hashlib.sha256).digest()
        self.send_seq += 1
        return {'ct': ct.hex(), 'mac': mac.hex()}

    def open(self, msg):
        ct = bytes.fromhex(msg['ct'])
        expected = hmac.new(self.dec_mac, struct.pack('>Q', self.recv_seq) + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, bytes.fromhex(msg['mac'])):
            raise ValueError('MAC не збігся, пакет змінений або не по порядку')
        self.recv_seq += 1
        iv, body = ct[:16], ct[16:]
        dec = Cipher(algorithms.AES(self.dec_key), modes.CBC(iv)).decryptor()
        data = dec.update(body) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(data) + unpadder.finalize()
