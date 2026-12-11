
from collections import Counter, defaultdict
import plotly.express as px


class ProtocolAnalyzer:
    """
    Analyzes protocol hierarchy and traffic volume.
    """

    def __init__(self, packets):
        self.packets = packets

        self.layer_counts = Counter()
        self.protocol_packets = Counter()
        self.protocol_bytes = defaultdict(int)

        self.total_packets = len(packets)
        self.total_bytes = sum(
            packet["length"] for packet in packets
        )

    def analyze(self):

        for packet in self.packets:

            # Count every protocol layer occurrence
            for layer in packet["layers"]:
                self.layer_counts[layer] += 1

            # Assign each packet to its highest protocol
            protocol = packet["protocol"]

            self.protocol_packets[protocol] += 1
            self.protocol_bytes[protocol] += packet["length"]

        results = []

        for protocol, count in self.protocol_packets.most_common():

            volume = self.protocol_bytes[protocol]

            percentage = (
                count / self.total_packets * 100
                if self.total_packets else 0
            )

            volume_percentage = (
                volume / self.total_bytes * 100
                if self.total_bytes else 0
            )

            results.append({
                "protocol": protocol,
                "packets": count,
                "volume_bytes": volume,
                "packet_percentage": round(percentage, 2),
                "volume_percentage": round(
                    volume_percentage, 2
                )
            })

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "layer_hierarchy": dict(
                self.layer_counts.most_common()
            ),
            "protocol_distribution": results
        }

    def create_charts(self, results):

        protocols = [
            item["protocol"]
            for item in results["protocol_distribution"]
        ]

        packet_counts = [
            item["packets"]
            for item in results["protocol_distribution"]
        ]

        volumes = [
            item["volume_bytes"]
            for item in results["protocol_distribution"]
        ]

        # Chart 1: Protocol distribution
        pie_chart = px.pie(
            names=protocols,
            values=packet_counts,
            title="Protocol Distribution",
            hole=0.4
        )

        pie_chart.update_traces(
            textposition="inside",
            textinfo="percent+label"
        )

        # Chart 2: Traffic volume
        bar_chart = px.bar(
            x=protocols,
            y=volumes,
            title="Traffic Volume by Protocol",
            labels={
                "x": "Protocol",
                "y": "Volume (Bytes)"
            },
            text=volumes
        )

        bar_chart.update_layout(
            xaxis_title="Protocol",
            yaxis_title="Bytes",
            showlegend=False
        )

        return pie_chart, bar_chart

    def print_report(self, results):

        print("\n" + "=" * 70)
        print("              PROTOCOL ANALYSIS REPORT")
        print("=" * 70)

        print("Total packets:", results["total_packets"])
        print("Total bytes:", results["total_bytes"])

        print("\nPROTOCOL HIERARCHY")
        print("-" * 40)

        for layer, count in results[
            "layer_hierarchy"
        ].items():

            print(f"{layer:<15} {count:>8} packets")

        print("\nPROTOCOL DISTRIBUTION")
        print("-" * 70)

        print(
            f"{'Protocol':<15}"
            f"{'Packets':>10}"
            f"{'Volume':>14}"
            f"{'Packets %':>13}"
            f"{'Volume %':>12}"
        )

        for item in results["protocol_distribution"]:

            print(
                f"{item['protocol']:<15}"
                f"{item['packets']:>10}"
                f"{item['volume_bytes']:>14}"
                f"{item['packet_percentage']:>12.2f}%"
                f"{item['volume_percentage']:>11.2f}%"
            )

        print("=" * 70)
