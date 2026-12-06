import ipaddress
import random
import socket
import struct
import time


def _dns_decode_name(packet, offset):
    """Decode a DNS name, following compression pointers with loop/bounds checks."""
    labels, jumped, next_offset, seen = [], False, offset, set()
    while True:
        if offset >= len(packet):
            raise ValueError("Обрезано DNS-имя")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Обрезан DNS pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer in seen or pointer >= len(packet):
                raise ValueError("Некорректный DNS pointer")
            seen.add(pointer)
            if not jumped:
                next_offset = offset + 2
            offset, jumped = pointer, True
            continue
        if length & 0xC0:
            raise ValueError("Некорректная метка DNS")
        offset += 1
        if length == 0:
            if not jumped:
                next_offset = offset
            break
        if length > 63 or offset + length > len(packet):
            raise ValueError("Некорректная длина DNS-метки")
        labels.append(packet[offset:offset + length].decode("ascii").lower())
        offset += length
    return ".".join(labels), next_offset


def parse_dns_response(packet, expected_id, expected_name, expected_type=1):
    """Validate DNS response/question and return decoded answer records."""
    if len(packet) < 12:
        raise ValueError("DNS-пакет короче заголовка")
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    if tid != expected_id:
        raise ValueError("ID DNS-ответа не совпадает с запросом")
    if not flags & 0x8000:
        raise ValueError("Пакет не является DNS-ответом")
    if flags & 0x7800:
        raise ValueError("Неожиданный DNS opcode")
    if flags & 0x0200:
        raise ValueError("DNS-ответ усечён (TC=1)")
    if flags & 0x000F:
        raise ValueError("DNS RCODE " + str(flags & 0x000F))
    if qd != 1:
        raise ValueError("DNS-ответ должен содержать ровно один вопрос")
    qname, pos = _dns_decode_name(packet, 12)
    if pos + 4 > len(packet):
        raise ValueError("Обрезан DNS question")
    qtype, qclass = struct.unpack("!HH", packet[pos:pos + 4])
    pos += 4
    try:
        expected_wire_name = ".".join(
            label.encode("idna").decode("ascii")
            for label in str(expected_name).strip().rstrip(".").split(".")
        ).lower()
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Некорректное ожидаемое DNS-имя") from exc
    if qname != expected_wire_name or qtype != expected_type or qclass != 1:
        raise ValueError("DNS-ответ не соответствует запрошенному домену/типу")
    answers = []
    for _ in range(an):
        name, pos = _dns_decode_name(packet, pos)
        if pos + 10 > len(packet):
            raise ValueError("Обрезан DNS resource record")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[pos:pos + 10])
        pos += 10
        end = pos + rdlength
        if end > len(packet):
            raise ValueError("Обрезаны данные DNS-записи")
        value = None
        if rclass == 1 and rtype == 1 and rdlength == 4:
            value = socket.inet_ntop(socket.AF_INET, packet[pos:end])
        elif rclass == 1 and rtype == 28 and rdlength == 16:
            value = socket.inet_ntop(socket.AF_INET6, packet[pos:end])
        elif rclass == 1 and rtype == 5:
            value, _ = _dns_decode_name(packet, pos)
        elif rclass == 1:
            value = f"{rdlength} байт"
        answers.append({"name": name, "type": rtype, "ttl": ttl, "data": value})
        pos = end
    return answers


def build_dns_query(name, qtype=1, transaction_id=None):
    """Build a standards-compliant DNS query packet."""
    normalized = str(name or "").strip().rstrip(".")
    if not normalized or len(normalized) > 253:
        raise ValueError("Укажите корректное доменное имя для DNS-проверки")
    labels = [part.encode("idna") for part in normalized.split(".")]
    if any(not part or len(part) > 63 for part in labels):
        raise ValueError("Некорректное доменное имя для DNS-проверки")
    if 1 + sum(len(part) + 1 for part in labels) > 255:
        raise ValueError("DNS-имя превышает максимальную длину после IDNA-кодирования")
    qname = b"".join(bytes((len(part),)) + part for part in labels) + b"\x00"
    tid = random.randrange(0, 65536) if transaction_id is None else int(transaction_id)
    packet = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    packet += qname + struct.pack("!HH", int(qtype), 1)
    return tid, packet


def _recv_exact(sock, size):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise OSError("DNS TCP-соединение закрыто до получения полного ответа")
        chunks.extend(chunk)
    return bytes(chunks)


def query_dns_server(server_ip, query_name, qtype=1, timeout=5, port=53):
    """Query DNS over UDP and retry over TCP when the UDP response has TC=1."""
    address = ipaddress.ip_address(str(server_ip).strip())
    tid, packet = build_dns_query(query_name, qtype)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    deadline = time.monotonic() + max(0.1, float(timeout))

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError("Истекло общее время DNS-проверки")
        return value

    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("DNS-порт должен быть в диапазоне 1–65535")
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(remaining())
        sock.sendto(packet, (str(address), port))
        response, peer = sock.recvfrom(65535)
        peer_ip = ipaddress.ip_address(peer[0].split("%", 1)[0])
        if peer_ip != address or int(peer[1]) != port:
            raise ValueError("DNS-ответ получен не от выбранного сервера")

    if len(response) < 12:
        raise ValueError("DNS-пакет короче заголовка")
    response_id, flags = struct.unpack("!HH", response[:4])
    if response_id != tid:
        raise ValueError("ID DNS-ответа не совпадает с запросом")
    if flags & 0x0200:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(remaining())
            sock.connect((str(address), port))
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
            if length < 12:
                raise ValueError("DNS TCP-ответ короче заголовка")
            response = _recv_exact(sock, length)

    return parse_dns_response(response, tid, query_name, qtype)
