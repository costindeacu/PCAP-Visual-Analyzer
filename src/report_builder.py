
from pathlib import Path
from html import escape


class ReportBuilder:

    def build_report(
        self,
        output_file,
        protocol_results,
        pie_chart,
        bar_chart,
        conversation_results,
        network_graph,
        timeline_results,
        timeline_chart,
        extraction_results
    ):

        def table(headers, rows):
            header_html = "".join(
                f"<th>{escape(str(h))}</th>"
                for h in headers
            )

            body_html = ""

            for row in rows:
                cells = "".join(
                    f"<td>{escape(str(value))}</td>"
                    for value in row
                )
                body_html += f"<tr>{cells}</tr>"

            return (
                f"<table><thead><tr>{header_html}</tr>"
                f"</thead><tbody>{body_html}</tbody></table>"
            )

        # Protocol table
        protocol_rows = [
            [
                p["protocol"],
                p["packets"],
                f'{p["packet_percentage"]}%',
                f'{p["volume_bytes"]:,}',
                f'{p["volume_percentage"]}%'
            ]
            for p in protocol_results["protocol_distribution"]
            if p["protocol"] != "_WS.DISSECTOR_BUG"
        ]

        protocol_table = table(
            ["Protocol", "Packets", "Packets %",
             "Volume (bytes)", "Volume %"],
            protocol_rows
        )

        hierarchy_rows = [
            [name, count]
            for name, count
            in protocol_results["layer_hierarchy"].items()
        ]

        hierarchy_table = table(
            ["Protocol Layer", "Occurrences"],
            hierarchy_rows
        )

        # Top conversations
        conversation_rows = [
            [
                item["transport"],
                item["endpoint_a"],
                item["endpoint_b"],
                item["packets"],
                f'{item["bytes"]:,}'
            ]
            for item in conversation_results["top_conversations"]
        ]

        conversation_table = table(
            ["Transport", "Endpoint A", "Endpoint B",
             "Packets", "Bytes"],
            conversation_rows
        )

        # Traffic timeline
        timeline_rows = [
            [item["second"], item["packets"]]
            for item in sorted(
                timeline_results["timeline"],
                key=lambda x: x["packets"],
                reverse=True
            )[:10]
        ]

        timeline_table = table(
            ["Second", "Packets"],
            timeline_rows
        )

        # Extracted information
        dns_rows = [
            [name, count]
            for name, count
            in extraction_results["dns_names"].most_common()
        ]

        http_rows = [
            [name, count]
            for name, count
            in extraction_results["http_hosts"].most_common()
        ]

        tls_rows = [
            [name, count]
            for name, count
            in extraction_results["tls_sni_names"].most_common()
        ]

        dns_table = table(["DNS Domain", "Occurrences"], dns_rows)
        http_table = table(["HTTP Host", "Occurrences"], http_rows)
        tls_table = table(["TLS SNI", "Occurrences"], tls_rows)

        # Interactive Plotly charts
        charts = [
            pie_chart.to_html(
                full_html=False,
                include_plotlyjs="cdn"
            ),
            bar_chart.to_html(
                full_html=False,
                include_plotlyjs=False
            ),
            network_graph.to_html(
                full_html=False,
                include_plotlyjs=False
            ),
            timeline_chart.to_html(
                full_html=False,
                include_plotlyjs=False
            )
        ]

        # Executive summary
        total_packets = protocol_results["total_packets"]
        total_bytes = protocol_results["total_bytes"]

        top_protocol = (
            protocol_results["protocol_distribution"][0]["protocol"]
            if protocol_results["protocol_distribution"]
            else "N/A"
        )

        top_peak = max(
            timeline_results["timeline"],
            key=lambda x: x["packets"]
        )

        html_content = f"""
<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>PCAP Visual Analyzer - Final Report</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    padding: 30px;
    background: #f3f6fa;
    color: #25364a;
    font-family: Arial, sans-serif;
}}

.container {{
    max-width: 1250px;
    margin: auto;
}}

header {{
    background: #173b5e;
    color: white;
    padding: 30px;
    border-radius: 12px;
}}

header h1 {{
    margin-top: 0;
}}

section {{
    background: white;
    padding: 25px;
    margin-top: 25px;
    border-radius: 12px;
    box-shadow: 0 2px 8px #0000000c;
}}

h2 {{
    color: #226b9f;
    margin-top: 0;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 15px;
    margin-top: 25px;
}}

.card {{
    background: white;
    padding: 20px;
    border-radius: 10px;
    box-shadow: 0 2px 8px #00000010;
}}

.card h3 {{
    font-size: 14px;
    color: #65758b;
}}

.number {{
    font-size: 28px;
    font-weight: bold;
    color: #2878b5;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 15px;
    font-size: 14px;
}}

th, td {{
    padding: 11px;
    border-bottom: 1px solid #e1e6ed;
    text-align: left;
}}

th {{
    background: #226b9f;
    color: white;
}}

tr:hover {{
    background: #f2f7fc;
}}

.chart {{
    width: 100%;
    overflow-x: auto;
}}

.note {{
    background: #edf5fb;
    padding: 15px;
    border-left: 4px solid #2878b5;
    margin-top: 15px;
}}

footer {{
    text-align: center;
    color: #718096;
    margin: 35px;
    font-size: 13px;
}}

@media(max-width: 650px) {{
    body {{
        padding: 10px;
    }}

    section {{
        padding: 12px;
        overflow-x: auto;
    }}
}}

</style>
</head>

<body>

<div class="container">

<header>
<h1>PCAP Visual Analyzer</h1>
<p>Automated Network Traffic Analysis Report</p>
<p>Interactive analysis of PCAP / PCAPNG traffic</p>
</header>

<div class="cards">

<div class="card">
<h3>Total Packets</h3>
<div class="number">{total_packets:,}</div>
</div>

<div class="card">
<h3>Total Traffic</h3>
<div class="number">{total_bytes:,}</div>
<p>Bytes</p>
</div>

<div class="card">
<h3>Top Protocol</h3>
<div class="number">{escape(top_protocol)}</div>
</div>

<div class="card">
<h3>Network Conversations</h3>
<div class="number">{conversation_results["total_conversations"]}</div>
</div>

<div class="card">
<h3>Traffic Duration</h3>
<div class="number">{timeline_results["duration_seconds"]} s</div>
</div>

<div class="card">
<h3>Traffic Peaks</h3>
<div class="number">{timeline_results["peak_count"]}</div>
</div>

</div>

<section>
<h2>1. Executive Summary</h2>

<p>
The analyzed capture contains {total_packets:,} packets
and {total_bytes:,} bytes of network traffic.
The most frequent main protocol is {escape(top_protocol)}.
</p>

<p>
The capture contains
{conversation_results["total_conversations"]} conversations
and {conversation_results["total_host_links"]} host communication links.
</p>

<p>
The highest traffic concentration occurred at second
{top_peak["second"]}, with {top_peak["packets"]} packets.
</p>

<div class="note">
<strong>Analysis note:</strong>
Traffic peaks are identified using the 95th percentile threshold.
</div>
</section>

<section>
<h2>2. Protocol Hierarchy</h2>
{hierarchy_table}
</section>

<section>
<h2>3. Protocol Distribution</h2>
<div class="chart">{charts[0]}</div>
</section>

<section>
<h2>4. Traffic Volume by Protocol</h2>
<div class="chart">{charts[1]}</div>
</section>

<section>
<h2>5. Top 10 Network Conversations</h2>
{conversation_table}
</section>

<section>
<h2>6. Network Communication Graph</h2>
<div class="chart">{charts[2]}</div>
</section>

<section>
<h2>7. Network Traffic Timeline</h2>
<p>
Average packets per second:
{timeline_results["average_packets_per_second"]}
</p>
<p>
95th percentile threshold:
{timeline_results["peak_threshold"]}
</p>
<div class="chart">{charts[3]}</div>
<h3>Top 10 Traffic Seconds</h3>
{timeline_table}
</section>

<section>
<h2>8. DNS Domain Names</h2>
{dns_table}
</section>

<section>
<h2>9. HTTP Hosts</h2>
{http_table}
</section>

<section>
<h2>10. TLS Server Name Indication</h2>
{tls_table}
</section>

<footer>
Generated automatically by PCAP Visual Analyzer
</footer>

</div>
</body>
</html>
"""

        output_path = Path(output_file)
        output_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        output_path.write_text(
            html_content,
            encoding="utf-8"
        )

        print(
            "[SUCCESS] Final HTML report generated:",
            output_path
        )

        return output_path
