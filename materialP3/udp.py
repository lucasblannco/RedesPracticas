'''
    icmp.py
    
    Funciones necesarias para implementar el nivel UDP
    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''
from ip import registerIPProtocol, sendIPDatagram
import socket
import logging
import struct

UDP_HLEN = 8
UDP_PROTO = 17

def getUDPSourcePort():
    '''
        Nombre: getUDPSourcePort
        Descripción: Esta función obtiene un puerto origen libre en la máquina actual.
        Argumentos:
            -Ninguno
        Retorno: Entero de 16 bits con el número de puerto origen disponible
          
    '''
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('', 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    portNum =  s.getsockname()[1]
    s.close()
    return portNum

def process_UDP_datagram(us, header, data, srcIP):

    # Comprobar que tenemos al menos los 8 bytes de cabecera UDP
    if len(data) < UDP_HLEN:
        return

    # Extraer los campos de la cabecera UDP
    srcPort, dstPort, udp_length, checksum = struct.unpack('!HHHH', data[:8])

    # Extraer los datos, quitando la cabecera UDP
    udp_data = data[8:]

    # Mostrar la información solicitada
    logging.debug('Puerto origen UDP: %d', srcPort)
    logging.debug('Puerto destino UDP: %d', dstPort)
    logging.debug('Datos UDP: %s', udp_data)


def sendUDPDatagram(data, dstPort, dstIP):

    # Obtener un puerto origen disponible
    srcPort = getUDPSourcePort()

    # Calcular la longitud total del datagrama UDP
    udp_length = UDP_HLEN + len(data)

    if udp_length > 65535:
        return False

    # Construir la cabecera UDP
    udp_header = struct.pack('!HHHH', srcPort, dstPort, udp_length, 0)

    # Añadir los datos a la cabecera
    udp_datagram = udp_header + data

    # Enviar el datagrama UDP mediante IP
    return sendIPDatagram(dstIP, udp_datagram, UDP_PROTO)


def initUDP():
    registerIPProtocol(process_UDP_datagram, UDP_PROTO)