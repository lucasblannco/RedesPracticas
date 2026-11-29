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
    '''
        Nombre: process_UDP_datagram
        Descripción: Esta función procesa un datagrama UDP. Esta función se ejecutará por cada datagrama IP que contenga
        un 17 en el campo protocolo de IP
        Esta función debe realizar, al menos, las siguientes tareas:
            -Extraer los campos de la cabecera UDP
            -Loggear (usando logging.debug) los siguientes campos:
                -Puerto origen
                -Puerto destino
                -Datos contenidos en el datagrama UDP

        Argumentos:
            -us: son los datos de usuarios pasados por pcap_loop (en nuestro caso este valor será siempre None)
            -header: estructura pcap_pkthdr que contiene los campos len, caplen y ts.
            -data: array de bytes con el conenido del datagrama UDP
            -srcIP: dirección IP que ha enviado el datagrama actual.
        Retorno: Ninguno
          
    '''

    # Comprobamos que tenemos por lo menos los 8 bytes de cabecera UDP
    if len(data) < UDP_HLEN:
        return

    # Extraer los campos de la cabecera udp
    srcPort, dstPort, udp_length, checksum = struct.unpack('!HHHH', data[:8])

    # Extraer los datos, quitando la cabecera UDP
    udp_data = data[8:]

    # Mostrar la información solicitada
    logging.debug('Puerto origen UDP: %d', srcPort)
    logging.debug('Puerto destino UDP: %d', dstPort)
    logging.debug('Tamaño datagrama completo UDP: %d', udp_length)
    logging.debug('Datos UDP: %s', udp_data)


def sendUDPDatagram(data, dstPort, dstIP):
    '''
        Nombre: sendUDPDatagram
        Descripción: Esta función construye un datagrama UDP y lo envía
        Esta función debe realizar, al menos, las siguientes tareas:
            -Construir la cabecera UDP:
                -El puerto origen lo obtendremos llamando a getUDPSourcePort
                -El valor de checksum lo pondremos siempre a 0
            -Añadir los datos
            -Enviar el datagrama resultante llamando a sendIPDatagram

        Argumentos:
            -data: array de bytes con los datos a incluir como payload en el datagrama UDP
            -dstPort: entero de 16 bits que indica el número de puerto destino a usar
            -dstIP: entero de 32 bits con la IP destino del datagrama UDP
        Retorno: True o False en función de si se ha enviado el datagrama correctamente o no
          
    '''

    # Cogemos un puerto origen disponible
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
    '''
        Nombre: initUDP
        Descripción: Esta función inicializa el nivel UDP
        Esta función debe realizar, al menos, las siguientes tareas:
            -Registrar (llamando a registerIPProtocol) la función process_UDP_datagram con el valor de protocolo 17

        Argumentos:
            -Ninguno
        Retorno: Ninguno
          
    '''
    registerIPProtocol(process_UDP_datagram, UDP_PROTO)