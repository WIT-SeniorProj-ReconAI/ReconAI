"""Helper for parsing nmap NSE script output from ``-oX`` XML.

The SMB and SSH modules run targeted nmap scripts (``--script ...``) and read the
human-readable ``output`` of each ``<script>`` element under the scanned port.
Kept here so both modules share one tested parser.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET


def parse_port_scripts(xml_text: str, port: int) -> dict[str, str]:
    """Return ``{script_id: output_text}`` for the given ``port`` in nmap XML.

    Tolerant of malformed/empty input (returns ``{}``) so a flaky nmap run can't
    crash the pipeline.
    """
    text = xml_text.strip()
    if not text:
        return {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return {}

    scripts: dict[str, str] = {}
    for port_el in root.iter("port"):
        if port_el.get("portid") != str(port):
            continue
        for script_el in port_el.findall("script"):
            sid = script_el.get("id")
            if sid:
                scripts[sid] = (script_el.get("output") or "").strip()
    return scripts
