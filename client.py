import asyncio
import os
import sys
import json
from cryptography.hazmat.primitives.asymmetric import padding as apad
from cryptography.hazmat.primitives import hashes, serialization
from proto import send_msg, recv_msg, make_keys, finished_data, Channel

HOST = os.environ.get('HOST', '127.0.0.1')
PORT = int(os.environ.get('PORT', 5050))


def short(b, n=16):
    return b.hex()[:n * 2] + '...'


async def main():
    reader, writer = await asyncio.open_connection(HOST, PORT)
    print(f'Підключено до {HOST}:{PORT}')
    transcript = b''

    client_random = os.urandom(32)
    transcript += await send_msg(writer, 'client_hello', {'random': client_random.hex()})
    print('[1] client_hello, client_random =', short(client_random))

    msg, raw = await recv_msg(reader)
    assert msg['type'] == 'server_hello'
    transcript += raw
    server_random = bytes.fromhex(msg['random'])
    public_key = serialization.load_pem_public_key(msg['public_key'].encode())
    print('[2] server_hello, server_random =', short(server_random))
    print('    публічний ключ сервера: RSA', public_key.key_size, 'біт')
    print('[3] перевірку сертифіката в CA пропущено (базовий варіант)')

    premaster = os.urandom(48)
    encrypted = public_key.encrypt(premaster, apad.OAEP(
        mgf=apad.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    transcript += await send_msg(writer, 'premaster', {'data': encrypted.hex()})
    print('[4] premaster =', short(premaster), ' відправлено зашифрованим RSA-OAEP')

    master, keys = make_keys(premaster, client_random, server_random)
    print('[5] master secret =', short(master))
    print('    client_write_key =', keys['client_key'].hex(), ' server_write_key =', keys['server_key'].hex())
    channel = Channel(keys, 'client')

    mine = finished_data(master, 'client finished', transcript)
    sent = await send_msg(writer, 'finished', channel.seal(mine))
    transcript += sent
    print('[6] відправлено finished клієнта:', mine.hex())

    msg, raw = await recv_msg(reader)
    got = channel.open(msg)
    if got != finished_data(master, 'server finished', transcript):
        print('[6] finished сервера не збігся')
        return
    print('[6] finished сервера перевірено:', got.hex())
    print('[7] рукостискання завершене, далі AES-128-CBC + HMAC-SHA256\n')
    print('Команди: текст, /file <шлях>, /tamper <текст>, /exit')

    loop = asyncio.get_running_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        print('>', line)
        if line == '/exit':
            break
        if line.startswith('/file '):
            path = line[6:].strip()
            with open(path, 'rb') as f:
                content = f.read()
            payload = {'kind': 'file', 'name': os.path.basename(path), 'content': content.hex()}
        else:
            payload = {'kind': 'text', 'text': line.replace('/tamper ', '', 1)}
        packet = channel.seal(json.dumps(payload).encode())
        if line.startswith('/tamper '):
            ct = bytearray(bytes.fromhex(packet['ct']))
            ct[20] ^= 0x01
            packet['ct'] = ct.hex()
            print('  змінив 1 біт у шифротексті')
        await send_msg(writer, 'data', packet)
        print('  -> шифротекст:', packet['ct'][:48] + '...')
        try:
            msg, _ = await recv_msg(reader)
        except asyncio.IncompleteReadError:
            print('Сервер розірвав з\'єднання')
            break
        print('  <- шифротекст:', msg['ct'][:48] + '...')
        print('  сервер:', json.loads(channel.open(msg))['text'])
    writer.close()


if __name__ == '__main__':
    asyncio.run(main())
