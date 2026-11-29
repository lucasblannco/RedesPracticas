'''
    ip.py

    Funciones necesarias para implementar el nivel IP.
    Basado en el material de la práctica de Redes de Comunicaciones.
'''

from ethernet import registerEthCallback, sendEthernetFrame
from arp import initARP, getIP, ARPResolution
from fcntl import ioctl
import fcntl
import logging
import socket
import struct
import subprocess


SIOCGIFMTU = 0x8921
SIOCGIFNETMASK = 0x891b

# Protocolo IP -> función que procesa sus datos (1: ICMP, 17: UDP).
protocols = {}

IP_MIN_HLEN = 20
IP_MAX_HLEN = 60


# Estas cuatro funciones vienen implementadas en el material de la práctica.
def chksum(msg):
    '''Calcula el checksum IP y lo devuelve en el orden indicado por la práctica.'''
    s = 0
    y = 0xa29f
    for i in range(0, len(msg), 2):
        if (i + 1) < len(msg):
            a = msg[i]
            b = msg[i + 1]
            s = s + (a + (b << 8))
        elif (i + 1) == len(msg):
            s += msg[i]
        else:
            raise 'Error calculando el checksum'
    y = y & 0x00ff
    s = s + (s >> 16)
    s = ~s & 0xffff
    return s


def getMTU(interface):
    '''Devuelve la MTU de una interfaz.'''
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    ifr = struct.pack('16sH', interface.encode('utf-8'), 0)
    mtu = struct.unpack('16sH', ioctl(s, SIOCGIFMTU, ifr))[1]
    s.close()
    return mtu


def getNetmask(interface):
    '''Devuelve la máscara de la interfaz como entero de 32 bits.'''
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ip = fcntl.ioctl(
        s.fileno(),
        SIOCGIFNETMASK,
        struct.pack('256s', interface[:15].encode('utf-8'))
    )[20:24]
    s.close()
    return struct.unpack('!I', ip)[0]


def getDefaultGW(interface):
    '''Devuelve la IP del gateway por defecto como entero de 32 bits.'''
    p = subprocess.Popen(
        ['ip r | grep default | awk \'{print $3}\''],
        stdout=subprocess.PIPE,
        shell=True
    )
    dfw = p.stdout.read().decode('utf-8')
    print(dfw)
    return struct.unpack('!I', socket.inet_aton(dfw))[0]


def process_IP_datagram(us, header, data, srcMac):
    '''Comprueba la cabecera IP recibida y entrega sus datos a ICMP o UDP.'''

    # 1. Leer la cabecera fija de IPv4 (20 bytes).
    if len(data) < IP_MIN_HLEN:
        return

    version_ihl, tos, total_length, ipid, flags_offset, ttl, protocol, \
        checksum, srcIP, dstIP = struct.unpack('!BBHHHBBHII', data[:20])

    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    # 2. Comprobar que la cabecera y el datagrama son válidos.
    if version != 4 or ihl < IP_MIN_HLEN or ihl > IP_MAX_HLEN:
        return
    if len(data) < ihl or total_length < ihl or total_length > len(data):
        return
    if chksum(data[:ihl]) != 0:
        logging.debug('Checksum IP incorrecto')
        return

    # 3. Extraer las banderas y el desplazamiento del fragmento.
    df = (flags_offset >> 14) & 1
    mf = (flags_offset >> 13) & 1
    offset = (flags_offset & 0x1FFF) * 8

    logging.debug('Longitud cabecera IP: %d', ihl)
    logging.debug('IPID: %d', ipid)
    logging.debug('TTL: %d', ttl)
    logging.debug('DF: %d, MF: %d', df, mf)
    logging.debug('Offset: %d', offset)
    logging.debug('IP origen: %s', socket.inet_ntoa(struct.pack('!I', srcIP)))
    logging.debug('IP destino: %s', socket.inet_ntoa(struct.pack('!I', dstIP)))
    logging.debug('Protocolo: %d', protocol)

    # No reensamblamos: los fragmentos posteriores al primero se descartan.
    if offset != 0:
        return

    # 4. Quitar la cabecera IP y pasar los datos al protocolo superior.
    payload = data[ihl:total_length]
    if protocol in protocols:
        protocols[protocol](us, header, payload, srcIP)


def registerIPProtocol(callback, protocol):
    '''Asocia un número de protocolo IP con su función de recepción.'''
    protocols[protocol] = callback


def initIP(interface, opts=None):
    '''Inicializa ARP, los datos de la interfaz y la recepción de IPv4.'''
    global myIP, MTU, netmask, defaultGW, ipOpts, IPID

    if initARP(interface) == -1:
        return False

    myIP = getIP(interface)
    MTU = getMTU(interface)
    netmask = getNetmask(interface)

    # Intentamos obtener el gateway
    try:
        defaultGW = getDefaultGW(interface)
    except OSError:
        defaultGW = None

    ipOpts = opts

    registerEthCallback(process_IP_datagram, 0x0800)

    IPID = 9 
    return True


def getCopiedIPOptions(options):
    '''Obtiene las opciones que deben copiarse a los fragmentos siguientes.'''
    copied = bytearray()
    i = 0

    while i < len(options):
        kind = options[i]
        if kind == 0:       # Fin de opciones.
            break
        if kind == 1:       # Opción de relleno de un byte.
            i += 1
            continue

        if i + 1 >= len(options):
            return None
        size = options[i + 1]
        if size < 2 or i + size > len(options):
            return None

        if kind & 0x80:     # Bit que indica si debe copiarse.
            copied.extend(options[i:i + size])
        i += size

    copied.extend(b'\x00' * ((-len(copied)) % 4))
    return bytes(copied)


def sendIPDatagram(dstIP, data, protocol):
    '''Construye y envía uno o varios fragmentos IPv4.'''
    global IPID

    # 1. Preparar las opciones y comprobar el tamaño máximo de IPv4.
    options = bytes(ipOpts) if ipOpts is not None else b''
    options += b'\x00' * ((-len(options)) % 4)
    if len(options) > 40 or 20 + len(options) + len(data) > 65535:
        return False

    copied_options = getCopiedIPOptions(options)
    if copied_options is None:
        return False

    # 2. Si el destino está fuera de nuestra red, enviamos al gateway.
    if (dstIP & netmask) == (myIP & netmask):
        next_hop = dstIP
    else:
        if defaultGW is None:
            logging.error('No hay gateway para alcanzar la IP destino')
            return False

        next_hop = defaultGW

    dst_mac = ARPResolution(next_hop)
    if dst_mac is None:
        return False

    # 3. Crear y enviar cada fragmento en el mismo bucle.
    offset = 0
    first = True

    while first or offset < len(data):
        frag_options = options if first else copied_options
        header_length = 20 + len(frag_options)
        max_data = MTU - header_length
        remaining = len(data) - offset

        if max_data < 0:
            return False

        if remaining > max_data:
            # Todos los fragmentos salvo el último llevan múltiplos de 8.
            fragment_size = (max_data // 8) * 8
            if fragment_size == 0:
                return False
            mf = 1
        else:
            fragment_size = remaining
            mf = 0

        fragment_data = data[offset:offset + fragment_size]

        # 4. Construir la cabecera IPv4 (checksum inicialmente a cero).
        version_ihl = (4 << 4) | (header_length // 4)
        total_length = header_length + fragment_size
        flags_offset = (mf << 13) | (offset // 8)

        ip_header = struct.pack(
            '!BBHHHBBHII',
            version_ihl, 1, total_length, IPID, flags_offset,
            64, protocol, 0, myIP, dstIP
        ) + frag_options

        # Se usa 'H', sin '!', porque así devuelve chksum su resultado.
        checksum = chksum(ip_header)
        ip_header = ip_header[:10] + struct.pack('H', checksum) + ip_header[12:]

        ip_datagram = ip_header + fragment_data
        if sendEthernetFrame(ip_datagram, len(ip_datagram), 0x0800, dst_mac) != 0:
            return False

        offset += fragment_size
        first = False

    # Todos los fragmentos compartían IPID; se incrementa una sola vez.
    IPID = (IPID + 1) & 0xFFFF
    return True