# Encrypted Local P2P Chat

A Python terminal app for chatting directly between two devices on the same local network. One device listens for a TCP connection and the other connects to it. No central server is needed.

## Try it on one computer

From the project folder, install the dependency with Python 3:

```bash
python3 -m pip install "cryptography>=40"
```

Open two terminals in the project folder and run this command in each:

```bash
python3 chat.py
```

1. In the first terminal, enter `1` to listen on port `5003`.
2. In the second terminal, enter `2` to connect. Enter `127.0.0.1` for the IP address and `5003` for the port.
3. Type a message in either terminal and press Enter. It appears in the other terminal with the prefix `Peer:`.

Press **Ctrl+C** in each terminal to quit.

To chat across two devices, install the dependency and run the app on both. Use the listening device’s local IP address instead of `127.0.0.1`.

## How it works

- `chat.py` manages the TCP connection and uses separate threads to send and receive messages.
- `encryption.py` uses X25519 to establish a shared key and ChaCha20-Poly1305 to encrypt messages and check their integrity.

This is a learning project. The app does not verify the identity of the other peer. Use it on a trusted network and avoid sharing sensitive information.
