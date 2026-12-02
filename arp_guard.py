
import csv
import os
import time
from datetime import datetime

import pox.core
import pox.openflow.libopenflow_01 as of
from pox.lib.revent import EventHalt
from pox.lib.recoco import Timer
from pox.lib.packet.arp import arp
from pox.lib.addresses import EthAddr, IPAddr
from pox.lib.util import dpid_to_str, str_to_bool

log = pox.core.getLogger()

ARP_ETHERTYPE = 0x0806
BLOCK_PRIORITY = 65535

CSV_FIELDS = [
    "timestamp_iso", "switch", "ip", "severity",
    "latency_ms", "mitigation_ms", "total_ms", "action", "dry_run",
]


class ArpGuard(object):
    def __init__(self, dry_run=False, csv_path="pox_deteccoes.csv"):
        self.dry_run = dry_run
        self.csv_path = csv_path
        self.known_mac = {}
        self.blocked = set()
        self.pending = {}
        self.stats = {
            "packet_in": 0,
            "packet_in_arp": 0,
            "flow_mod_guard": 0,
            "barrier": 0
        }
        self._init_csv()

    def _init_csv(self):
        if not os.path.exists(self.csv_path):
            with open(self.csv_path, "w", newline="", encoding="utf-8") as f:
                csv.DictWriter(f, fieldnames=CSV_FIELDS).writeheader()

    def _write_csv(
        self,
        dpid,
        ip,
        severity,
        latency_ms,
        mitigation_ms,
        action
    ):
        total = (
            latency_ms + mitigation_ms
            if latency_ms is not None and mitigation_ms is not None
            else None
        )

        with open(self.csv_path, "a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=CSV_FIELDS).writerow({
                "timestamp_iso": datetime.now().isoformat(timespec="milliseconds"),
                "switch": dpid_to_str(dpid),
                "ip": ip,
                "severity": severity,
                "latency_ms": "%.3f" % latency_ms if latency_ms is not None else "",
                "mitigation_ms": "%.3f" % mitigation_ms if mitigation_ms is not None else "",
                "total_ms": "%.3f" % total if total is not None else "",
                "action": action,
                "dry_run": self.dry_run,
            })

    def register(self, nexus):
        nexus.addListenerByName(
            "PacketIn",
            self._handle_PacketIn,
            priority=100
        )
        nexus.addListenerByName("BarrierIn", self._handle_BarrierIn)
        Timer(10, self._report_stats, recurring=True)

    def _handle_PacketIn(self, event):
        t_rx = time.perf_counter()
        self.stats["packet_in"] += 1

        try:
            packet = event.parsed
        except Exception:
            return

        if packet is None or not packet.parsed:
            return

        a = packet.find("arp")

        if a is None:
            return

        self.stats["packet_in_arp"] += 1

        if a.opcode not in (arp.REQUEST, arp.REPLY):
            return

        ip = str(a.protosrc)
        mac = str(a.hwsrc).lower()

        if ip == "0.0.0.0":
            return

        trusted = self.known_mac.get(ip)

        if trusted is None:
            self.known_mac[ip] = mac
            log.info(
                "Binding aprendido: %s -> %s (porta %s)",
                ip, mac, event.port
            )
            return

        if mac == trusted:
            return

        latency_ms = (time.perf_counter() - t_rx) * 1000.0
        key = (ip, mac)

        if self.dry_run:
            log.warning(
                "[DRY-RUN] ALERTA: %s anunciado por %s (confiavel: %s) | "
                "deteccao: %.3f ms. Bloquearia o MAC impostor.",
                ip, mac, trusted, latency_ms
            )
            self._write_csv(
                event.dpid,
                ip,
                "spoofing_mac",
                latency_ms,
                None,
                "dry_run_detect"
            )
            return

        if key in self.blocked:
            return EventHalt

        t_alert = time.perf_counter()

        log.warning(
            "ALERTA: %s anunciado por %s (confiavel: %s) | "
            "deteccao: %.3f ms",
            ip, mac, trusted, latency_ms
        )

        msg = of.ofp_flow_mod()
        msg.priority = BLOCK_PRIORITY
        msg.match = of.ofp_match(
            dl_type=ARP_ETHERTYPE,
            dl_src=EthAddr(mac),
            nw_src=IPAddr(ip)
        )

        event.connection.send(msg)

        barrier = of.ofp_barrier_request()
        self.pending[barrier.xid] = (
            t_alert,
            event.dpid,
            ip,
            mac,
            latency_ms
        )

        event.connection.send(barrier)

        self.blocked.add(key)
        self.stats["flow_mod_guard"] += 1

        return EventHalt

    def _handle_BarrierIn(self, event):
        item = self.pending.pop(event.ofp.xid, None)

        if item is None:
            return

        self.stats["barrier"] += 1

        t_alert, dpid, ip, mac, latency_ms = item
        mitigation_ms = (time.perf_counter() - t_alert) * 1000.0

        log.warning(
            "MAC impostor %s (forjando %s) bloqueado. "
            "Tempo de mitigacao: %.3f ms",
            mac, ip, mitigation_ms
        )

        self._write_csv(
            dpid,
            ip,
            "spoofing_mac",
            latency_ms,
            mitigation_ms,
            "block_mac:%s" % mac
        )

    def _report_stats(self):
        log.info(
            "[stats] packet_in=%d (arp=%d) flow_mod_guard=%d barrier=%d",
            self.stats["packet_in"],
            self.stats["packet_in_arp"],
            self.stats["flow_mod_guard"],
            self.stats["barrier"]
        )


def launch(dry_run=False, csv="pox_deteccoes.csv"):
    guard = ArpGuard(
        dry_run=str_to_bool(dry_run),
        csv_path=str(csv)
    )

    guard.register(pox.core.core.openflow)
    pox.core.core.register("arp_guard", guard)

    log.info(
        "arp_guard ativo (dry_run=%s, csv=%s)",
        guard.dry_run,
        guard.csv_path
    )
