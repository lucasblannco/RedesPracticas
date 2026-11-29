'''
    practica3.py
    Envía datagramas UDP o ICMP sobre protocolo IP.

    Autor: Javier Ramos <javier.ramos@uam.es>
    2022 EPS-UAM
'''

from udp import initUDP, sendUDPDatagram
from icmp import initICMP, sendICMPMessage
from ip import initIP
from ethernet import startEthernetLevel, stopEthernetLevel

import sys
import argparse
import struct
import logging
import socket

from argparse import RawTextHelpFormatter


DST_PORT = 53
ICMP_ECHO_REQUEST_TYPE = 8
ICMP_ECHO_REQUEST_CODE = 0
ICMP_ID = 9

ipRROption = bytes([7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0])


if __name__ == "__main__":

    ICMP_SEQNUM = 0

    # 1. Configurar argumentos del programa
    parser = argparse.ArgumentParser(
        description='Envía datagramas UDP o mensajes ICMP con diferentes opciones',
        formatter_class=RawTextHelpFormatter
    )

    parser.add_argument(
        '--itf',
        dest='interface',
        default=False,
        help='Interfaz a abrir'
    )

    parser.add_argument(
        '--dstIP',
        dest='dstIP',
        default=False,
        help='Dirección IP destino'
    )

    parser.add_argument(
        '--debug',
        dest='debug',
        default=False,
        action='store_true',
        help='Activar mensajes de depuración'
    )

    parser.add_argument(
        '--addOptions',
        dest='addOptions',
        default=False,
        action='store_true',
        help='Añadir opciones a los datagramas IP'
    )

    parser.add_argument(
        '--dataFile',
        dest='dataFile',
        default=False,
        help='Fichero con datos a enviar'
    )

    parser.add_argument(
        '--icmpsize',
        type=int,
        default=None,
        help='Tamaño total del mensaje ICMP Echo Request en bytes'
    )

    args = parser.parse_args()

    # 2. Configurar logging
    if args.debug:
        logging.basicConfig(
            level=logging.DEBUG,
            format='[%(asctime)s %(levelname)s]\t%(message)s'
        )
    else:
        logging.basicConfig(
            level=logging.INFO,
            format='[%(asctime)s %(levelname)s]\t%(message)s'
        )

    # 3. Comprobar argumentos obligatorios
    if args.interface is False:
        logging.error('No se ha especificado interfaz')
        parser.print_help()
        sys.exit(-1)

    if args.dstIP is False:
        logging.error('No se ha especificado dirección IP')
        parser.print_help()
        sys.exit(-1)

    # 4. Preparar opciones IP
    ipOpts = None

    if args.addOptions:
        ipOpts = ipRROption

    # 5. Preparar datos UDP
    udp_data = bytes([
        0, 6, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        3, 0x77, 0x77, 0x77,
        6, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65,
        3, 0x63, 0x6f, 0x6d,
        0, 0, 1, 0, 1
    ])

    if args.dataFile:
        with open(args.dataFile, 'r') as f:
            # Leemos el contenido del fichero
            data = f.read()

            # Pasamos los datos de cadena a bytes
            udp_data = data.encode()

    # 6. Preparar datos ICMP
    icmp_data = b'ABCDEFGHIJKL'

    if args.icmpsize is not None:

        # El mensaje ICMP necesita al menos 8 bytes de cabecera
        if args.icmpsize < 8:
            parser.error('El tamaño ICMP debe ser como mínimo 8 bytes')

        # Comprobar el tamaño máximo permitido por IPv4
        max_icmp_size = 65535 - 20 - len(ipOpts or b'')

        if args.icmpsize > max_icmp_size:
            parser.error('El tamaño ICMP supera el máximo permitido por IPv4')

        # Calcular cuántos bytes de datos necesitamos
        data_size = args.icmpsize - 8

        # Rellenar los datos con letras de la A a la Z
        alphabet = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

        icmp_data = bytes(
            alphabet[i % 26] for i in range(data_size)
        )

    # 7. Inicializar los protocolos
    startEthernetLevel(args.interface)

    initICMP()
    initUDP()

    if initIP(args.interface, ipOpts) == False:
        logging.error('Inicializando nivel IP')
        sys.exit(-1)

    # Convertir la IP destino a un entero de 32 bits
    dstIP = struct.unpack('!I', socket.inet_aton(args.dstIP))[0]

    # 8. Menú principal
    while True:

        try:
            msg = input(
                '\n\tIntroduzca opcion:\n'
                '\t1. Enviar ping\n'
                '\t2. Enviar datagrama UDP\n'
                '\tq. Salir\n'
            )

            if msg == 'q':
                break

            elif msg == '1':

                sendICMPMessage(
                    icmp_data,
                    ICMP_ECHO_REQUEST_TYPE,
                    ICMP_ECHO_REQUEST_CODE,
                    ICMP_ID,
                    ICMP_SEQNUM,
                    dstIP
                )

                ICMP_SEQNUM = (ICMP_SEQNUM + 1) & 0xFFFF

            elif msg == '2':

                sendUDPDatagram(
                    udp_data,
                    DST_PORT,
                    dstIP
                )

        except KeyboardInterrupt:
            print('\n')
            break

    # 9. Cerrar el nivel Ethernet
    logging.info('Cerrando ....')
    stopEthernetLevel()