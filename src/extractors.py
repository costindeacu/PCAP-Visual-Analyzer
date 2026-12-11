
from collections import Counter
from html import escape
import os


class TrafficExtractor:
    """
    Extracts DNS names, HTTP hosts and TLS SNI values
    from normalized packet data.
    """

    def __init__(self, packets):
        self.packets = packets

    def analyze(self):

        dns_names = Counter()
        http_hosts = Counter()
        tls_sni_names = Counter()

        for packet in self.packets:

            # DNS names
            dns_name = packet.get("dns_query")

            if dns_name:
                dns_names[dns_name.strip().lower()] += 1

            # HTTP hosts
            http_host = packet.get("http_host")

            if http_host:
                http_hosts[http_host.strip().lower()] += 1

            # TLS Server Name Indication
            sni = packet.get("tls_sni")

            if sni:
                tls_sni_names[sni.strip().lower()] += 1

        results = {
            "dns_names": dns_names,
            "http_hosts": http_hosts,
            "tls_sni_names": tls_sni_names,
            "total_dns": sum(dns_names.values()),
            "total_http": sum(http_hosts.values()),
            "total_tls_sni": sum(tls_sni_names.values())
        }

        return results

    def print_report(self, results):

        print("\n" + "=" * 70)
        print("              NETWORK TRAFFIC EXTRACTION")
        print("=" * 70)

        print("\nDNS NAMES")
        print("-" * 50)

        if results["dns_names"]:
            for name, count in results["dns_names"].most_common():
                print(f"{name:<40} {count:>5}")
        else:
            print("No DNS names found.")

        print("\nHTTP HOSTS")
        print("-" * 50)

        if results["http_hosts"]:
            for host, count in results["http_hosts"].most_common():
                print(f"{host:<40} {count:>5}")
        else:
            print("No HTTP hosts found.")

        print("\nTLS SNI NAMES")
        print("-" * 50)

        if results["tls_sni_names"]:
            for name, count in results[
                "tls_sni_names"
            ].most_common():
                print(f"{name:<40} {count:>5}")
        else:
            print("No TLS SNI names found.")

        print("\nEXTRACTION SUMMARY")
        print("-" * 50)
        print("DNS entries:", results["total_dns"])
        print("HTTP entries:", results["total_http"])
        print("TLS SNI entries:", results["total_tls_sni"])

        print("=" * 70)

    def generate_html(self, results, output_file):

        def create_table(counter, column_name):

            if not counter:
                return (
                    "<p class='empty'>"
                    "No information available."
                    "</p>"
                )

            rows = ""

            for value, count in counter.most_common():

                rows += (
                    "<tr>"
                    f"<td>{escape(str(value))}</td>"
                    f"<td>{count}</td>"
                    "</tr>"
                )

            return (
                "<table>"
                "<thead><tr>"
                f"<th>{column_name}</th>"
                "<th>Occurrences</th>"
                "</tr></thead>"
                f"<tbody>{rows}</tbody>"
                "</table>"
            )

        dns_table = create_table(
            results["dns_names"], "DNS Domain"
        )

        http_table = create_table(
            results["http_hosts"], "HTTP Host"
        )

        tls_table = create_table(
            results["tls_sni_names"], "TLS SNI"
        )

        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Network Traffic Extraction Report</title>

<style>
body {{
    font-family: Arial, sans-serif;
    background: #f4f6f9;
    color: #263445;
    margin: 0;
    padding: 30px;
}}

.container {{
    max-width: 1100px;
    margin: auto;
}}

h1 {{
    color: #183b5b;
}}

h2 {{
    color: #2878b5;
    margin-top: 35px;
}}

.summary {{
    display: flex;
    gap: 20px;
    flex-wrap: wrap;
}}

.card {{
    background: white;
    padding: 20px;
    border-radius: 10px;
    flex: 1;
    min-width: 170px;
    box-shadow: 0 2px 8px #00000012;
}}

.number {{
    font-size: 30px;
    font-weight: bold;
    color: #2878b5;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
    margin-top: 15px;
}}

th, td {{
    padding: 12px;
    text-align: left;
    border-bottom: 1px solid #ddd;
}}

th {{
    background: #2878b5;
    color: white;
}}

tr:hover {{
    background: #eef5fb;
}}

.empty {{
    padding: 15px;
    background: white;
    color: #777;
}}

footer {{
    margin-top: 40px;
    color: #777;
    font-size: 13px;
}}
</style>
</head>

<body>
<div class="container">

<h1>Network Traffic Extraction Report</h1>
<p>DNS, HTTP and TLS Server Name Indication analysis</p>

<div class="summary">

<div class="card">
<h3>DNS Entries</h3>
<div class="number">{results["total_dns"]}</div>
</div>

<div class="card">
<h3>HTTP Entries</h3>
<div class="number">{results["total_http"]}</div>
</div>

<div class="card">
<h3>TLS SNI Entries</h3>
<div class="number">{results["total_tls_sni"]}</div>
</div>

</div>

<h2>1. DNS Domain Names</h2>
<p>Domain names extracted from DNS queries.</p>
{dns_table}

<h2>2. HTTP Hosts</h2>
<p>Host values extracted from HTTP headers.</p>
{http_table}

<h2>3. TLS Server Name Indication</h2>
<p>Server names extracted from TLS ClientHello messages.</p>
{tls_table}

<footer>
Generated automatically by PCAP Visual Analyzer.
</footer>

</div>
</body>
</html>
"""

        os.makedirs(
            os.path.dirname(output_file) or ".",
            exist_ok=True
        )

        with open(
            output_file,
            "w",
            encoding="utf-8"
        ) as file:

            file.write(html_content)

        print(
            "\n[SUCCESS] HTML extraction report generated:",
            output_file
        )
