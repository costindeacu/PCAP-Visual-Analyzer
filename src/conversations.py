
from collections import defaultdict
import networkx as nx
import plotly.graph_objects as go


class ConversationAnalyzer:
    """
    Analyzes network conversations between hosts.
    Generates Top 10 conversations and a communication graph.
    """

    def __init__(self, packets):
        self.packets = packets
        self.conversations = defaultdict(
            lambda: {
                "packets": 0,
                "bytes": 0
            }
        )

        self.host_traffic = defaultdict(
            lambda: {
                "packets": 0,
                "bytes": 0
            }
        )

    def analyze(self):

        for packet in self.packets:

            src = packet["src_ip"]
            dst = packet["dst_ip"]

            if not src or not dst:
                continue

            if src == dst:
                continue

            src_port = packet["src_port"]
            dst_port = packet["dst_port"]

            if src_port is not None and dst_port is not None:
                transport = (
                    "TCP" if "TCP" in packet["layers"]
                    else "UDP"
                )

                endpoint_a = (src, src_port)
                endpoint_b = (dst, dst_port)

                endpoints = tuple(
                    sorted([endpoint_a, endpoint_b])
                )

                key = (transport, endpoints)

            else:
                key = ("IP", tuple(sorted([src, dst])))

            self.conversations[key]["packets"] += 1
            self.conversations[key]["bytes"] += packet["length"]

            # Aggregate traffic between hosts
            host_pair = tuple(sorted([src, dst]))

            self.host_traffic[host_pair]["packets"] += 1
            self.host_traffic[host_pair]["bytes"] += packet["length"]

        return self._build_results()

    def _build_results(self):

        top = sorted(
            self.conversations.items(),
            key=lambda item: item[1]["bytes"],
            reverse=True
        )[:10]

        top_conversations = []

        for key, stats in top:

            transport, endpoints = key

            if len(endpoints[0]) == 2:
                src = f"{endpoints[0][0]}:{endpoints[0][1]}"
                dst = f"{endpoints[1][0]}:{endpoints[1][1]}"
            else:
                src = endpoints[0]
                dst = endpoints[1]

            top_conversations.append({
                "transport": transport,
                "endpoint_a": src,
                "endpoint_b": dst,
                "packets": stats["packets"],
                "bytes": stats["bytes"]
            })

        return {
            "total_conversations": len(self.conversations),
            "total_host_links": len(self.host_traffic),
            "top_conversations": top_conversations,
            "host_traffic": dict(self.host_traffic)
        }

    def create_graph(self, results):

        graph = nx.Graph()

        for (host_a, host_b), stats in results[
            "host_traffic"
        ].items():

            graph.add_edge(
                host_a,
                host_b,
                packets=stats["packets"],
                bytes=stats["bytes"]
            )

        if graph.number_of_nodes() == 0:
            raise ValueError(
                "No IP communication found in capture."
            )

        positions = nx.spring_layout(
            graph,
            seed=42,
            k=1.2
        )

        # Create edges
        edge_x = []
        edge_y = []

        for host_a, host_b in graph.edges():

            x0, y0 = positions[host_a]
            x1, y1 = positions[host_b]

            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])

        edge_trace = go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1.5, color="#888"),
            hoverinfo="none"
        )

        # Create nodes
        node_x = []
        node_y = []
        node_text = []
        node_size = []

        for node in graph.nodes():

            x, y = positions[node]

            node_x.append(x)
            node_y.append(y)

            traffic = sum(
                graph[node][neighbor]["bytes"]
                for neighbor in graph.neighbors(node)
            )

            packets = sum(
                graph[node][neighbor]["packets"]
                for neighbor in graph.neighbors(node)
            )

            node_size.append(
                max(15, min(55, 12 + traffic / 5000))
            )

            node_text.append(
                f"IP: {node}<br>"
                f"Traffic: {traffic:,} bytes<br>"
                f"Packets: {packets:,}"
            )

        node_trace = go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=list(graph.nodes()),
            textposition="top center",
            hovertext=node_text,
            hoverinfo="text",
            marker=dict(
                size=node_size,
                color="#2389DA",
                line=dict(width=2, color="white")
            )
        )

        figure = go.Figure(
            data=[edge_trace, node_trace]
        )

        figure.update_layout(
            title="Network Communication Graph",
            showlegend=False,
            hovermode="closest",
            template="plotly_white",
            xaxis=dict(
                showgrid=False,
                zeroline=False,
                visible=False
            ),
            yaxis=dict(
                showgrid=False,
                zeroline=False,
                visible=False
            )
        )

        return figure

    def print_report(self, results):

        print("\n" + "=" * 85)
        print("              NETWORK CONVERSATION ANALYSIS")
        print("=" * 85)

        print(
            "Total conversations:",
            results["total_conversations"]
        )

        print(
            "Host communication links:",
            results["total_host_links"]
        )

        print("\nTOP 10 CONVERSATIONS")
        print("-" * 85)

        for index, item in enumerate(
            results["top_conversations"], start=1
        ):

            print(f"\n#{index}")
            print("Transport:", item["transport"])
            print("Endpoint A:", item["endpoint_a"])
            print("Endpoint B:", item["endpoint_b"])
            print("Packets:", item["packets"])
            print("Volume:", item["bytes"], "bytes")

        print("\n" + "=" * 85)
