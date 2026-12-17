import asyncio
import os
import json
from cryptography.hazmat.primitives.asymmetric import rsa, padding as apad
from cryptography.hazmat.primitives import hashes, serialization
from proto import send_msg, recv_msg, make_keys, finished_data, Channel

HOST = '127.0.0.1'
PORT = int(os.environ.get('PORT', 5050))


def short(b, n=16):
    return b.hex()[:n * 2] + '...'


async def handle(reader, writer):
    peer = writer.get_extra_info('peername')
    print(f'Підключився клієнт {peer[0]}:{peer[1]}')
    transcript = b''

    msg, raw = await recv_msg(reader)
    assert msg['type'] == 'client_hello'
    transcript += raw
    client_random = bytes.fromhex(msg['random'])
    print('[1] client_hello, client_random =', short(client_random))

    server_random = os.urandom(32)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    raw = await send_msg(writer, 'server_hello', {'random': server_random.hex(), 'public_key': pub_pem})
    transcript += raw
    print('[2] server_hello, server_random =', short(server_random))
    print('    згенеровано RSA-2048, публічний ключ відправлено')

    msg, raw = await recv_msg(reader)
    assert msg['type'] == 'premaster'
    transcript += raw
    encrypted = bytes.fromhex(msg['data'])
    premaster = private_key.decrypt(encrypted, apad.OAEP(
        mgf=apad.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    print('[4] отримано зашифрований premaster (' + str(len(encrypted)) + ' байт), розшифровано:', short(premaster))

    master, keys = make_keys(premaster, client_random, server_random)
    print('[5] master secret =', short(master))
    print('    client_write_key =', keys['client_key'].hex(), ' server_write_key =', keys['server_key'].hex())
    channel = Channel(keys, 'server')

    msg, raw = await recv_msg(reader)
    assert msg['type'] == 'finished'
    got = channel.open(msg)
    expected = finished_data(master, 'client finished', transcript)
    if got != expected:
        print('[6] finished клієнта не збігся, розриваю')
        writer.close()
        return
    print('[6] finished клієнта перевірено:', got.hex())
    transcript += raw
    mine = finished_data(master, 'server finished', transcript)
    await send_msg(writer, 'finished', channel.seal(mine))
    print('[6] відправлено finished сервера:', mine.hex())
    print('[7] рукостискання завершене, далі AES-128-CBC + HMAC-SHA256\n')

    try:
        while True:
            msg, _ = await recv_msg(reader)
            print('  <- шифротекст:', msg['ct'][:48] + '...')
            data = json.loads(channel.open(msg))
            if data['kind'] == 'file':
                name = 'received_' + os.path.basename(data['name'])
                with open(name, 'wb') as f:
                    f.write(bytes.fromhex(data['content']))
                print(f'  файл {data["name"]} ({len(data["content"]) // 2} байт) збережено як {name}')
                reply = f'файл {data["name"]} отримав'
            else:
                print('  клієнт:', data['text'])
                reply = 'сервер отримав: ' + data['text']
            await send_msg(writer, 'data', channel.seal(json.dumps({'kind': 'text', 'text': reply}).encode()))
    except asyncio.IncompleteReadError:
        print('Клієнт відключився')
    except ValueError as e:
        print('Помилка:', e)
        print('З\'єднання розірвано')
    writer.close()


async def main():
    server = await asyncio.start_server(handle, HOST, PORT)
    print(f'Сервер слухає {HOST}:{PORT}')
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
