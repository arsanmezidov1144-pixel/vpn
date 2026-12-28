import { connect } from 'cloudflare:sockets';

// 1. Вставьте сюда свой UUID (сгенерируйте свой на uuidgenerator.net)
const userID = 'd342d11e-d424-4583-b36e-524ab1f0afa4';

// 2. Резервный прокси-IP (нужен для доступа к сайтам, которые сам Cloudflare не открывает напрямую)
const proxyIP = 'cdn.xn--b6gac.eu.org';

export default {
  async fetch(request) {
    const upgradeHeader = request.headers.get('Upgrade');
    if (!upgradeHeader || upgradeHeader !== 'websocket') {
      const url = new URL(request.url);
      if (url.pathname === `/${userID}`) {
        const host = request.headers.get('Host');
        const vlessLink = `vless://${userID}@${host}:443?encryption=none&security=tls&sni=${host}&type=ws&host=${host}&path=%2F#CF-VPN`;
        return new Response(vlessLink, { status: 200 });
      }
      return new Response('OK', { status: 200 });
    }
    return await vlessOverWSHandler(request);
  }
};

async function vlessOverWSHandler(request) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  webSocket.accept();

  let remoteSocket = null;
  let isDns = false;

  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
  const readableWebSocketStream = makeReadableWebSocketStream(webSocket, earlyDataHeader);

  readableWebSocketStream.pipeTo(new WritableStream({
    async write(chunk) {
      if (remoteSocket) {
        const writer = remoteSocket.writable.getWriter();
        await writer.write(chunk);
        writer.releaseLock();
        return;
      }

      const { hasError, addressType, addressRemote, portRemote, rawDataIndex, vlessVersion, isUDP } = processVlessHeader(chunk, userID);
      if (hasError) throw new Error('Invalid VLESS header');
      if (isUDP && portRemote !== 53) throw new Error('UDP only supported for DNS');

      const vlessResponseHeader = new Uint8Array([vlessVersion[0], 0]);
      const rawClientData = chunk.slice(rawDataIndex);

      if (isUDP) {
        isDns = true;
        handleDNSQuery(rawClientData, webSocket, vlessResponseHeader);
        return;
      }

      remoteSocket = await connectAndWrite(addressRemote, portRemote, rawClientData, proxyIP);
      remoteSocketToWS(remoteSocket, webSocket, vlessResponseHeader);
    }
  })).catch(() => webSocket.close());

  return new Response(null, { status: 101, webSocket: client });
}

async function connectAndWrite(address, port, data, fallbackIP) {
  try {
    const socket = connect({ hostname: address, port });
    const writer = socket.writable.getWriter();
    await writer.write(data);
    writer.releaseLock();
    return socket;
  } catch {
    const socket = connect({ hostname: fallbackIP, port });
    const writer = socket.writable.getWriter();
    await writer.write(data);
    writer.releaseLock();
    return socket;
  }
}

function makeReadableWebSocketStream(webSocketServer, earlyDataHeader) {
  return new ReadableStream({
    start(controller) {
      webSocketServer.addEventListener('message', (e) => controller.enqueue(e.data));
      webSocketServer.addEventListener('close', () => controller.close());
      webSocketServer.addEventListener('error', (e) => controller.error(e));
      if (earlyDataHeader) {
        try {
          const bin = Uint8Array.from(atob(earlyDataHeader.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
          controller.enqueue(bin.buffer);
        } catch {}
      }
    }
  });
}

function processVlessHeader(buffer, userID) {
  if (buffer.byteLength < 24) return { hasError: true };
  const version = new Uint8Array(buffer.slice(0, 1));
  const uuidBytes = new Uint8Array(buffer.slice(1, 17));
  const hex = [...uuidBytes].map(b => b.toString(16).padStart(2, '0')).join('');
  const reqUUID = `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
  if (reqUUID !== userID) return { hasError: true };

  const optLength = new Uint8Array(buffer.slice(17, 18))[0];
  const command = new Uint8Array(buffer.slice(18 + optLength, 19 + optLength))[0];
  const isUDP = command === 2;
  const portIndex = 19 + optLength;
  const portRemote = new DataView(buffer.slice(portIndex, portIndex + 2)).getUint16(0);

  let addressIndex = portIndex + 2;
  const addressType = new Uint8Array(buffer.slice(addressIndex, addressIndex + 1))[0];
  let addressLength = 0, addressValueIndex = addressIndex + 1, addressRemote = '';

  if (addressType === 1) {
    addressLength = 4;
    addressRemote = new Uint8Array(buffer.slice(addressValueIndex, addressValueIndex + addressLength)).join('.');
  } else if (addressType === 2) {
    addressLength = new Uint8Array(buffer.slice(addressValueIndex, addressValueIndex + 1))[0];
    addressValueIndex += 1;
    addressRemote = new TextDecoder().decode(buffer.slice(addressValueIndex, addressValueIndex + addressLength));
  } else if (addressType === 3) {
    addressLength = 16;
    const dv = new DataView(buffer.slice(addressValueIndex, addressValueIndex + addressLength));
    const ipv6 = [];
    for (let i = 0; i < 8; i++) ipv6.push(dv.getUint16(i * 2).toString(16));
    addressRemote = ipv6.join(':');
  } else {
    return { hasError: true };
  }
  return { hasError: false, addressType, addressRemote, portRemote, rawDataIndex: addressValueIndex + addressLength, vlessVersion: version, isUDP };
}

async function remoteSocketToWS(remoteSocket, webSocket, header) {
  let hasHeader = false;
  await remoteSocket.readable.pipeTo(new WritableStream({
    write(chunk) {
      if (webSocket.readyState !== 1) return;
      if (!hasHeader) {
        const res = new Uint8Array(header.length + chunk.byteLength);
        res.set(header);
        res.set(new Uint8Array(chunk), header.length);
        webSocket.send(res);
        hasHeader = true;
      } else {
        webSocket.send(chunk);
      }
    }
  })).catch(() => webSocket.close());
}

async function handleDNSQuery(udpChunk, webSocket, header) {
  try {
    const tcpSocket = connect({ hostname: '8.8.4.4', port: 53 });
    const writer = tcpSocket.writable.getWriter();
    await writer.write(udpChunk);
    writer.releaseLock();
    await remoteSocketToWS(tcpSocket, webSocket, header);
  } catch {}
}
