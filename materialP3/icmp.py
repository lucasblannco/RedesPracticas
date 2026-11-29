'''
    icmp.py
    
    Funciones necesarias para implementar el nivel ICMP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''
from ip import *
from threading import Lock
import struct
import time

ICMP_PROTO = 1


ICMP_ECHO_REQUEST_TYPE = 8
ICMP_ECHO_REPLY_TYPE = 0

timeLock = Lock()
icmp_send_times = {}

def process_ICMP_message(us, header, data, srcIp):

    # Comprobar que tenemos al menos los 8 bytes de cabecera ICMP
    if len(data) < 8:
        return

    # Comprobar el checksum ICMP
    if chksum(data) != 0:
        logging.debug('Checksum ICMP incorrecto')
        return

    # Extraer los campos de la cabecera ICMP
    icmp_type, code, checksum, icmp_id, icmp_seqnum = struct.unpack(
        '!BBHHH', data[:8]
    )

    # Mostrar tipo y código
    logging.debug('ICMP Type: %d', icmp_type)
    logging.debug('ICMP Code: %d', code)

    # Si recibimos un Echo Request, enviar un Echo Reply
    if icmp_type == ICMP_ECHO_REQUEST_TYPE:

        icmp_data = data[8:]

        sendICMPMessage(
            icmp_data,
            ICMP_ECHO_REPLY_TYPE,
            0,
            icmp_id,
            icmp_seqnum,
            srcIp
        )

    # Si recibimos un Echo Reply, calcular el RTT
    elif icmp_type == ICMP_ECHO_REPLY_TYPE:

        # Buscar el tiempo de envío del Echo Request
        key = (srcIp, icmp_id, icmp_seqnum)

        with timeLock:
            send_time = icmp_send_times.pop(key, None)

        if send_time is None:
            return

        # Obtener el tiempo de recepción desde la cabecera pcap
        receive_time = header.ts.tv_sec + header.ts.tv_usec / 1000000

        # Calcular el RTT en milisegundos
        rtt = (receive_time - send_time) * 1000

        print(f'RTT: {rtt:.3f} ms')
    

def sendICMPMessage(data, type, code, icmp_id, icmp_seqnum, dstIP):

    # Comprobar que el tipo de mensaje está soportado
    if type != ICMP_ECHO_REQUEST_TYPE and type != ICMP_ECHO_REPLY_TYPE:
        return False

    # Construir la cabecera ICMP con checksum a cero
    icmp_header = struct.pack('!BBHHH', type, code, 0, icmp_id, icmp_seqnum)

    # Añadir los datos
    icmp_message = icmp_header + data

    # Calcular e introducir el checksum
    checksum = chksum(icmp_message)
    icmp_message = icmp_message[:2] + struct.pack('H', checksum) + icmp_message[4:]

    # Si enviamos un Echo Request, guardar el tiempo de envío
    if type == ICMP_ECHO_REQUEST_TYPE:
        with timeLock:
            icmp_send_times[(dstIP, icmp_id, icmp_seqnum)] = time.time()

    # Enviar mediante IP
    return sendIPDatagram(dstIP, icmp_message, ICMP_PROTO)
   
def initICMP():

    # Registrar ICMP como protocolo de nivel superior a IP
    registerIPProtocol(process_ICMP_message, ICMP_PROTO)