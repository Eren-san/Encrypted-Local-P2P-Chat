# Encrypted Local P2P Chat

A Python terminal app for chatting directly between two devices on the same local network. One device listens for a TCP connection and the other connects to it. No central server is needed.

## Set up both devices

Connect both devices to the same local network. On each device, open a terminal in the project folder and install the dependency with Python 3:

```bash
python3 -m pip install "cryptography>=40"
```

## Chat between two devices

**Device 1 — Listen**

1. Run `python3 chat.py` and enter `1`.
2. Wait for `Listening on port 5003`.
3. Find this device’s local IPv4 address in its network settings. On Linux, you can also run `hostname -I` in another terminal.

**Device 2 — Connect**

1. Run `python3 chat.py` and enter `2`.
2. Enter Device 1’s local IP address and port `5003`. Replace the example IP below with the address you found.

```text
Enter ip: 192.168.1.105
Enter port: 5003
```

Once connected, type a message on either device and press Enter. The other device displays it with the prefix `Peer:`. Press **Ctrl+C** on each device to quit.

If the connection fails, check that the network allows devices to communicate and that Device 1’s firewall allows incoming TCP connections on port `5003` from your local network.

## Optional test on one computer

Open two terminals in the project folder and follow the same steps. Use the first terminal as Device 1 and the second as Device 2. Connect to `127.0.0.1` on port `5003`.

## How it works

- `chat.py` manages the TCP connection and uses separate threads to send and receive messages.
- `encryption.py` uses X25519 to establish a shared key and ChaCha20-Poly1305 to encrypt messages and check their integrity.

This is a learning project. The app does not verify the identity of the other peer. Use it on a trusted network and avoid sharing sensitive information.
