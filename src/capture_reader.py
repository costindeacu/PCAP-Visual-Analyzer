
import pyshark
import os


class CaptureReader:
    """
    Reads PCAP/PCAPNG files and converts packets
    into a normalized Python data structure.
    """

    def __init__(self, pcap_file):
        self.pcap_file = pcap_file

        self.tshark_path = (
            r"C:\Program Files\Wireshark\tshark.exe"
        )

        self.packets = []

    def read_capture(self):

        if not os.path.isfile(self.pcap_file):
            raise FileNotFoundError(
                f"PCAP file not found: {self.pcap_file}"
            )

        if not os.path.isfile(self.tshark_path):
            raise FileNotFoundError(
                "TShark executable not found."
            )

        print("[INFO] Opening capture:", self.pcap_file)

        capture = pyshark.FileCapture(
            self.pcap_file,
            tshark_path=self.tshark_path,
            keep_packets=False
        )

        try:
            for index, packet in enumerate(capture, start=1):

                packet_data = self._extract_packet(packet)

                self.packets.append(packet_data)

                if index % 250 == 0:
                    print(
                        f"[INFO] Processed {index} packets"
                    )

        finally:
            capture.close()

        print(
            f"[SUCCESS] Total packets read: "
            f"{len(self.packets)}"
        )

        return self.packets

    def _extract_packet(self, packet):

        layers = [
            layer.layer_name.upper()
            for layer in packet.layers
        ]

        highest_layer = packet.highest_layer.upper()

        # Timestamp
        timestamp = float(packet.sniff_timestamp)

        # Packet length
        length = int(packet.length)

        # Source and destination IP
        src_ip = None
        dst_ip = None

        if hasattr(packet, "ip"):
            src_ip = packet.ip.src
            dst_ip = packet.ip.dst

        elif hasattr(packet, "ipv6"):
            src_ip = packet.ipv6.src
            dst_ip = packet.ipv6.dst

        # Source and destination ports
        src_port = None
        dst_port = None

        if hasattr(packet, "tcp"):
            src_port = int(packet.tcp.srcport)
            dst_port = int(packet.tcp.dstport)

        elif hasattr(packet, "udp"):
            src_port = int(packet.udp.srcport)
            dst_port = int(packet.udp.dstport)

        # DNS query
        dns_query = None

        if hasattr(packet, "dns"):
            try:
                dns_query = packet.dns.qry_name
            except AttributeError:
                pass

        # HTTP host
        http_host = None

        if hasattr(packet, "http"):
            try:
                http_host = packet.http.host
            except AttributeError:
                pass

        # TLS SNI
        tls_sni = None

        if hasattr(packet, "tls"):
            try:
                tls_sni = packet.tls.handshake_extensions_server_name
            except AttributeError:
                pass

        return {
            "timestamp": timestamp,
            "length": length,
            "protocol": highest_layer,
            "layers": layers,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "dns_query": dns_query,
            "http_host": http_host,
            "tls_sni": tls_sni
        }

    def get_packets(self):
        return self.packets
