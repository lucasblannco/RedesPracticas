'''
    ip.py
    
    Funciones necesarias para implementar el nivel IP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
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

#Diccionario de protocolos. Las claves con los valores numéricos de protocolos de nivel superior a IP
#por ejemplo (1, 6 o 17) y los valores son los nombres de las funciones de callback a ejecutar.
protocols={}
#Tamaño mínimo de la cabecera IP
IP_MIN_HLEN = 20
#Tamaño máximo de la cabecera IP
IP_MAX_HLEN = 60

def chksum(msg):
    '''
        Nombre: chksum
        Descripción: Esta función calcula el checksum IP sobre unos datos de entrada dados (msg)
        Argumentos:
            -msg: array de bytes con el contenido sobre el que se calculará el checksum
        Retorno: Entero de 16 bits con el resultado del checksum en ORDEN DE RED
    '''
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
    '''
        Nombre: getMTU
        Descripción: Esta función obteiene la MTU para un interfaz dada
        Argumentos:
            -interface: cadena con el nombre la interfaz sobre la que consultar la MTU
        Retorno: Entero con el valor de la MTU para la interfaz especificada
    '''
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    ifr = struct.pack('16sH', interface.encode('utf-8'), 0)
    mtu = struct.unpack('16sH', ioctl(s, SIOCGIFMTU, ifr))[1]
    s.close()
    return mtu


def getNetmask(interface):
    '''
        Nombre: getNetmask
        Descripción: Esta función obteiene la máscara de red asignada a una interfaz 
        Argumentos:
            -interface: cadena con el nombre la interfaz sobre la que consultar la máscara
        Retorno: Entero de 32 bits con el valor de la máscara de red
    '''
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ip = fcntl.ioctl(
        s.fileno(),
        SIOCGIFNETMASK,
        struct.pack('256s', interface[:15].encode('utf-8'))
    )[20:24]
    s.close()
    return struct.unpack('!I', ip)[0]


def getDefaultGW(interface):
    '''
        Nombre: getDefaultGW
        Descripción: Esta función obteiene el gateway por defecto para una interfaz dada
        Argumentos:
            -interface: cadena con el nombre la interfaz sobre la que consultar el gateway
        Retorno: Entero de 32 bits con la IP del gateway
    '''
    p = subprocess.Popen(
        ['ip r | grep default | awk \'{print $3}\''],
        stdout=subprocess.PIPE,
        shell=True
    )
    dfw = p.stdout.read().decode('utf-8')
    print(dfw)
    return struct.unpack('!I', socket.inet_aton(dfw))[0]


def process_IP_datagram(us, header, data, srcMac):
    '''
        Nombre: process_IP_datagram
        Descripción: Esta función procesa datagramas IP recibidos.
            Se ejecuta una vez por cada trama Ethernet recibida con Ethertype 0x0800
            Esta función debe realizar, al menos, las siguientes tareas:
                -Extraer los campos de la cabecera IP (includa la longitud de la cabecera)
                -Calcular el checksum y comprobar que es correcto                    
                -Analizar los bits de de MF y el offset. Si el offset tiene un valor != 0 dejar de procesar el datagrama (no vamos a reensamblar)
                -Loggear (usando logging.debug) el valor de los siguientes campos:
                    -Longitud de la cabecera IP
                    -IPID
                    -TTL
                    -Valor de las banderas DF y MF
                    -Valor de offset
                    -IP origen y destino
                    -Protocolo
                -Comprobar si tenemos registrada una función de callback de nivel superior consultando el diccionario protocols y usando como
                clave el valor del campo protocolo del datagrama IP.
                    -En caso de que haya una función de nivel superior registrada, debe llamarse a dicha funciñón 
                    pasando los datos (payload) contenidos en el datagrama IP.
        
        Argumentos:
            -us: Datos de usuario pasados desde la llamada de pcap_loop. En nuestro caso será None
            -header: cabecera pcap_pktheader
            -data: array de bytes con el contenido del datagrama IP
            -srcMac: MAC origen de la trama Ethernet que se ha recibido
        Retorno: Ninguno
    '''

    # Leer la cabecera fija de ip 
    if len(data) < IP_MIN_HLEN:
        return

    version_ihl, tos, total_length, ipid, flags_offset, ttl, protocol, \
        checksum, srcIP, dstIP = struct.unpack('!BBHHHBBHII', data[:20])

    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4

    # Comprobar que la cabecera y el datagrama son validos
    if version != 4 or ihl < IP_MIN_HLEN or ihl > IP_MAX_HLEN:
        return
    if len(data) < ihl or total_length < ihl or total_length > len(data):
        return
    if chksum(data[:ihl]) != 0:
        logging.debug('Checksum IP incorrecto')
        return

    # Extraer las banderas y el desplazamiento del fragmento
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

    # No reensamblamos entonces los fragmentos que no tengan offset no los analizamos
    if offset != 0:
        return

    # Quitar la cabecera ip y pasar los datos al protocolo superior
    payload = data[ihl:total_length]
    if protocol in protocols:
        protocols[protocol](us, header, payload, srcIP)


def registerIPProtocol(callback, protocol):
    '''
        Nombre: registerIPProtocol
        Descripción: Esta función recibirá el nombre de una función y su valor de protocolo IP asociado y añadirá en la tabla 
            (diccionario) de protocolos de nivel superior dicha asociación. 
            Este mecanismo nos permite saber a qué función de nivel superior debemos llamar al recibir un datagrama IP  con un 
            determinado valor del campo protocolo (por ejemplo TCP o UDP).
            Por ejemplo, podemos registrar una función llamada process_UDP_datagram asociada al valor de protocolo 17 y otra 
            llamada process_ICMP_message asocaida al valor de protocolo 1. 
        Argumentos:
            -callback_fun: función de callback a ejecutar cuando se reciba el protocolo especificado. 
                La función que se pase como argumento debe tener el siguiente prototipo: funcion(us,header,data,srcIp):
                Dónde:
                    -us: son los datos de usuarios pasados por pcap_loop (en nuestro caso este valor será siempre None)
                    -header: estructura pcap_pkthdr que contiene los campos len, caplen y ts.
                    -data: payload del datagrama IP. Es decir, la cabecera IP NUNCA se pasa hacia arriba.
                    -srcIP: dirección IP que ha enviado el datagrama actual.
                La función no retornará nada. Si un datagrama se quiere descartar basta con hacer un return sin valor y dejará de procesarse.
            -protocol: valor del campo protocolo de IP para el cuál se quiere registrar una función de callback.
        Retorno: Ninguno 
    '''
    protocols[protocol] = callback


def initIP(interface, opts=None):
    '''
        Nombre: initIP
        Descripción: Esta función inicializará el nivel IP. Esta función debe realizar, al menos, las siguientes tareas:
            -Llamar a initARP para inicializar el nivel ARP
            -Obtener (llamando a las funciones correspondientes) y almacenar en variables globales los siguientes datos:
                -IP propia
                -MTU
                -Máscara de red (netmask)
                -Gateway por defecto
            -Almacenar el valor de opts en la variable global ipOpts
            -Registrar a nivel Ethernet (llamando a registerCallback) la función process_IP_datagram con el Ethertype 0x0800
            -Inicializar el valor de IPID con el número de pareja
        Argumentos:
            -interface: cadena de texto con el nombre de la interfaz sobre la que inicializar ip
            -opts: array de bytes con las opciones a nivel IP a incluir en los datagramas o None si no hay opciones a añadir
        Retorno: True o False en función de si se ha inicializado el nivel o no
    '''
    global myIP, MTU, netmask, defaultGW, ipOpts, IPID

    if initARP(interface) == -1:
        return False

    # Obtenemos los datos
    myIP = getIP(interface)
    MTU = getMTU(interface)
    netmask = getNetmask(interface)

    # Intentamos obtener el gateway
    try:
        defaultGW = getDefaultGW(interface)
    except OSError:
        defaultGW = None

    # Almacenamos el valor de options
    ipOpts = opts

    # Registramos a nivel de Ethernet
    registerEthCallback(process_IP_datagram, 0x0800)

    IPID = 9 
    return True


def getCopiedIPOptions(options):
    '''Obtiene las opciones que deben copiarse a los fragmentos siguientes. Es una función auxiliar. '''
    copied = bytearray()
    i = 0

    while i < len(options):
        kind = options[i]
        # Fin de opciones
        if kind == 0: 
            break
        # Opción de relleno de un byte
        if kind == 1:
            i += 1
            continue

        if i + 1 >= len(options):
            return None
        size = options[i + 1]
        if size < 2 or i + size > len(options):
            return None
        # Bit que indica si debe copiarse
        if kind & 0x80:
            copied.extend(options[i:i + size])
        i += size

    copied.extend(b'\x00' * ((-len(copied)) % 4))
    return bytes(copied)


def sendIPDatagram(dstIP, data, protocol):
    '''
        Nombre: sendIPDatagram
        Descripción: Esta función construye un datagrama IP y lo envía. En caso de que los datos a enviar sean muy grandes la función
        debe generar y enviar el número de fragmentos IP que sean necesarios.
        Esta función debe realizar, al menos, las siguientes tareas:
            -Determinar si se debe fragmentar o no y calcular el número de fragmentos
            -Para cada datagrama o fragmento:
                -Construir la cabecera IP con los valores que corresponda.Incluir opciones en caso de que ipOpts sea distinto de None
                -Calcular el checksum sobre la cabecera y añadirlo a la cabecera
                -Añadir los datos a la cabecera IP
                -En el caso de que sea un fragmento ajustar los valores de los campos MF y offset de manera adecuada
                -Enviar el datagrama o fragmento llamando a sendEthernetFrame. Para determinar la dirección MAC de destino
                al enviar los datagramas se debe hacer unso de la máscara de red:                  
            -Para cada datagrama (no fragmento):
                -Incrementar la variable IPID en 1.
        Argumentos:
            -dstIP: entero de 32 bits con la IP destino del datagrama 
            -data: array de bytes con los datos a incluir como payload en el datagrama
            -protocol: valor numérico del campo IP protocolo que indica el protocolo de nivel superior de los datos
            contenidos en el payload. Por ejemplo 1, 6 o 17.
        Retorno: True o False en función de si se ha enviado el datagrama correctamente o no
          
    '''
    global IPID

    # Preparar las opciones y comprobar el tamaño máximo de la ip
    options = bytes(ipOpts) if ipOpts is not None else b''
    options += b'\x00' * ((-len(options)) % 4)
    if len(options) > 40 or 20 + len(options) + len(data) > 65535:
        return False

    copied_options = getCopiedIPOptions(options)
    if copied_options is None:
        return False

    # Si el destino está fuera de nuestra red, enviamos al gateway por defecto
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

    # Crear y enviar cada fragmento en el mismo bucle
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
            # Todos los fragmentos salvo el último llevan múltiplos de 8
            fragment_size = (max_data // 8) * 8
            if fragment_size == 0:
                return False
            mf = 1
        else:
            fragment_size = remaining
            mf = 0

        fragment_data = data[offset:offset + fragment_size]

        # Construir la cabecera IP (checksum inicialmente a cero)
        version_ihl = (4 << 4) | (header_length // 4)
        total_length = header_length + fragment_size
        flags_offset = (mf << 13) | (offset // 8)

        ip_header = struct.pack(
            '!BBHHHBBHII',
            version_ihl, 1, total_length, IPID, flags_offset,
            64, protocol, 0, myIP, dstIP
        ) + frag_options

        checksum = chksum(ip_header)
        ip_header = ip_header[:10] + struct.pack('H', checksum) + ip_header[12:]

        ip_datagram = ip_header + fragment_data
        if sendEthernetFrame(ip_datagram, len(ip_datagram), 0x0800, dst_mac) != 0:
            return False

        offset += fragment_size
        first = False

    # Todos los fragmentos compartían ipid luego lo incrementamos
    IPID = (IPID + 1) & 0xFFFF
    return True