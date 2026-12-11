
from collections import Counter
import math
import plotly.graph_objects as go


class TimelineAnalyzer:
    """
    Analyzes packet traffic over time.
    Groups packets by second and identifies traffic peaks.
    """

    def __init__(self, packets):
        self.packets = packets

    def analyze(self):

        if not self.packets:
            raise ValueError("No packets available.")

        timestamps = [
            float(packet["timestamp"])
            for packet in self.packets
        ]

        start_time = min(timestamps)
        end_time = max(timestamps)

        duration = max(
            1,
            math.floor(end_time - start_time) + 1
        )

        # Count packets in each second
        packet_counts = Counter()

        for timestamp in timestamps:

            second = math.floor(timestamp - start_time)

            packet_counts[second] += 1

        # Include seconds with zero packets
        timeline = [
            {
                "second": second,
                "packets": packet_counts.get(second, 0)
            }
            for second in range(duration)
        ]

        values = [
            item["packets"]
            for item in timeline
        ]

        # Calculate 95th percentile
        sorted_values = sorted(values)

        percentile_index = math.ceil(
            0.95 * len(sorted_values)
        ) - 1

        threshold = sorted_values[
            percentile_index
        ]

        # Identify peaks strictly above the threshold
        peaks = [
            item for item in timeline
            if item["packets"] > threshold
        ]

        total_packets = len(self.packets)

        average = (
            total_packets / duration
            if duration else 0
        )

        return {
            "total_packets": total_packets,
            "duration_seconds": duration,
            "average_packets_per_second": round(
                average, 2
            ),
            "peak_threshold": threshold,
            "peak_count": len(peaks),
            "timeline": timeline,
            "peaks": peaks
        }

    def create_chart(self, results):

        timeline = results["timeline"]
        peaks = results["peaks"]

        seconds = [
            item["second"]
            for item in timeline
        ]

        counts = [
            item["packets"]
            for item in timeline
        ]

        figure = go.Figure()

        # Main traffic line
        figure.add_trace(
            go.Scatter(
                x=seconds,
                y=counts,
                mode="lines",
                name="Packets per second",
                line=dict(
                    width=2,
                    color="#2878B5"
                )
            )
        )

        # Peak markers
        if peaks:

            figure.add_trace(
                go.Scatter(
                    x=[
                        item["second"]
                        for item in peaks
                    ],
                    y=[
                        item["packets"]
                        for item in peaks
                    ],
                    mode="markers",
                    name="Traffic peaks",
                    marker=dict(
                        color="red",
                        size=11,
                        symbol="diamond"
                    ),
                    text=[
                        f"Second: {item['second']}<br>"
                        f"Packets: {item['packets']}"
                        for item in peaks
                    ],
                    hoverinfo="text"
                )
            )

        # Peak threshold
        figure.add_hline(
            y=results["peak_threshold"],
            line_dash="dash",
            line_color="orange",
            annotation_text="95th percentile threshold"
        )

        figure.update_layout(
            title="Network Traffic Timeline",
            xaxis_title="Seconds from capture start",
            yaxis_title="Number of packets",
            template="plotly_white",
            hovermode="x unified",
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="right",
                x=1
            )
        )

        return figure

    def print_report(self, results):

        print("\n" + "=" * 70)
        print("              NETWORK TRAFFIC TIMELINE")
        print("=" * 70)

        print(
            "Total packets:",
            results["total_packets"]
        )

        print(
            "Duration:",
            results["duration_seconds"],
            "seconds"
        )

        print(
            "Average packets/second:",
            results["average_packets_per_second"]
        )

        print(
            "95th percentile threshold:",
            results["peak_threshold"]
        )

        print(
            "Traffic peaks detected:",
            results["peak_count"]
        )

        print("\nTOP 10 TRAFFIC SECONDS")
        print("-" * 50)

        top_seconds = sorted(
            results["timeline"],
            key=lambda item: item["packets"],
            reverse=True
        )[:10]

        for item in top_seconds:

            print(
                f"Second {item['second']}: "
                f"{item['packets']} packets"
            )

        print("=" * 70)
