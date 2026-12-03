"""Unit tests for observability-backend auto-discovery."""

from __future__ import annotations

import unittest
from unittest import mock

from cmax import obs_discovery

SS_OUTPUT = """State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      4096   0.0.0.0:9090        0.0.0.0:*
LISTEN 0      4096   127.0.0.1:3000      0.0.0.0:*
LISTEN 0      4096   [::]:9400           [::]:*
LISTEN 0      4096   *:9100              *:*
LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*
"""


class SocketDiscoveryTests(unittest.TestCase):
    def test_unbracketed_ipv6_listener_preserves_complete_host(self) -> None:
        cases = {
            "::1:9090": "http://[::1]:9090",
            "2001:db8::1:9090": "http://[2001:db8::1]:9090",
            "::ffff:127.0.0.1:9090": "http://[::ffff:127.0.0.1]:9090",
            "fe80::1%eth0:9090": "http://[fe80::1%25eth0]:9090",
            "[::1]:9090": "http://[::1]:9090",
            ":::9090": "http://127.0.0.1:9090",
            "[::]:9090": "http://127.0.0.1:9090",
        }
        for address, expected in cases.items():
            with self.subTest(address=address):
                endpoints = obs_discovery.endpoints_from_sockets(
                    f"tcp6 0 0 {address} :::* LISTEN"
                )
                self.assertEqual([e.url for e in endpoints], [expected])

    def test_socket_discovery_separates_query_targets_from_exporter_platforms(self) -> None:
        endpoints = obs_discovery.endpoints_from_sockets(SS_OUTPUT)
        self.assertEqual(
            [e.url for e in endpoints],
            ["http://127.0.0.1:9090", "http://127.0.0.1:3000"],
        )
        self.assertEqual({e.platform for e in endpoints}, {"prometheus", "grafana"})
        platforms = obs_discovery.platforms_from_sockets(SS_OUTPUT)
        self.assertIn("dcgm-exporter", platforms)
        self.assertIn("node-exporter", platforms)

    def test_socket_formats_and_peer_column(self) -> None:
        self.assertEqual(
            [e.url for e in obs_discovery.endpoints_from_sockets("0.0.0.0:8428\n[::1]:10902\n")],
            ["http://127.0.0.1:8428", "http://[::1]:10902"],
        )
        netstat = (
            "Active Internet connections (only servers)\n"
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
            "tcp6       0      0 :::9090                 :::*                    LISTEN\n"
            "tcp6       0      0 :::3000                 :::*                    LISTEN\n"
        )
        self.assertEqual(
            [e.url for e in obs_discovery.endpoints_from_sockets(netstat)],
            ["http://127.0.0.1:9090", "http://127.0.0.1:3000"],
        )
        self.assertEqual(
            obs_discovery.parse_listening("LISTEN 0 128 10.0.0.5:9090 0.0.0.0:*"),
            [("10.0.0.5", 9090)],
        )


class ProcessDiscoveryTests(unittest.TestCase):
    def test_process_matching_and_default_targets(self) -> None:
        text = "systemd\nprometheus\ngrafana-server\nvictoria-metrics-prod\nsshd\n"
        self.assertEqual(
            obs_discovery.platforms_from_processes(text),
            ["prometheus", "grafana", "victoriametrics"],
        )
        for comm, platform, url in (
            ("grafana", "grafana", "http://127.0.0.1:3000"),
            ("vmselect-prod", "vmselect", None),
            ("prometheus-3.1.0", "prometheus", None),
            ("victoria-metric", "victoriametrics", "http://127.0.0.1:8428"),
        ):
            with self.subTest(comm=comm):
                self.assertEqual(obs_discovery.platforms_from_processes(f"{comm}\n"), [platform])
                if url:
                    self.assertEqual(
                        [e.url for e in obs_discovery.endpoints_from_processes(f"{comm}\n")],
                        [url],
                    )

    def test_exporter_and_agent_processes_are_excluded(self) -> None:
        for comm in ("prometheus-node", "grafana-agent", "prometheus-adapter", "vmagent"):
            with self.subTest(comm=comm):
                self.assertEqual(obs_discovery.platforms_from_processes(f"{comm}\n"), [])
                self.assertEqual(obs_discovery.endpoints_from_processes(f"{comm}\n"), [])


class AuditEvidenceTests(unittest.TestCase):
    def test_audit_evidence_endpoints_and_legacy_booleans(self) -> None:
        recorded = {
            "audit_data": {
                "healthChecks": {
                    "monitoringStack": {
                        "prometheus": True,
                        "grafana": False,
                        "endpoints": ["127.0.0.1:9090", "0.0.0.0:3000"],
                        "platforms": ["prometheus", "grafana", "dcgm-exporter"],
                    }
                }
            }
        }
        endpoints, platforms = obs_discovery.endpoints_from_audit(recorded)
        self.assertEqual(
            sorted(e.url for e in endpoints),
            ["http://127.0.0.1:3000", "http://127.0.0.1:9090"],
        )
        self.assertIn("dcgm-exporter", platforms)

        legacy = {
            "audit_data": {
                "healthChecks": {"monitoringStack": {"prometheus": True, "grafana": True}}
            }
        }
        endpoints, platforms = obs_discovery.endpoints_from_audit(legacy)
        self.assertEqual(
            sorted(e.url for e in endpoints),
            ["http://127.0.0.1:3000", "http://127.0.0.1:9090"],
        )
        self.assertEqual(sorted(platforms), ["grafana", "prometheus"])

    def test_missing_audit_evidence_is_not_an_error(self) -> None:
        self.assertEqual(obs_discovery.endpoints_from_audit({}), ([], []))
        self.assertEqual(obs_discovery.endpoints_from_audit({"audit_data": "broken"}), ([], []))


class KubernetesDiscoveryTests(unittest.TestCase):
    def test_synthetic_helm_release_prefix_does_not_consume_the_target_budget(self) -> None:
        prefix = "synthetic-prometheus-stack-"
        scrape_components = [
            "kubelet", "coredns", "kube-dns", "kube-state-metrics",
            "kube-proxy", "kube-controller-manager", "kube-scheduler",
            "metrics-server", "node-exporter", "operator", "alertmanager",
        ]
        items = [{
            "metadata": {"name": prefix + component, "namespace": "synthetic"},
            "spec": {"ports": [{"name": "http", "port": 9090}]},
        } for component in scrape_components]
        items += [{
            "metadata": {"name": prefix + component, "namespace": "synthetic"},
            "spec": {"ports": [{"name": "http", "port": port}]},
        } for component, port in (("grafana", 3000), ("prometheus", 9090))]
        result = obs_discovery.discover(
            {}, sockets="", processes="", services={"items": items}
        )
        self.assertEqual([(e.url, e.platform) for e in result.endpoints], [
            (f"http://{prefix}grafana.synthetic.svc.cluster.local:3000", "grafana"),
            (f"http://{prefix}prometheus.synthetic.svc.cluster.local:9090", "prometheus"),
        ])

    def test_service_component_names_identify_only_query_backends(self) -> None:
        cases = [
            ("synthetic-prometheus-stack-kubelet", None),
            ("synthetic-prometheus-stack-coredns", None),
            ("synthetic-prometheus-stack-kube-state-metrics", None),
            ("synthetic-grafana-stack-database", None),
            ("synthetic-mimir-stack-memcached", None),
            ("synthetic-vmselect-stack-kubelet", None),
            ("synthetic-victoria-metrics-cluster-vmstorage", None),
            ("synthetic-thanos-store", None),
            ("synthetic-thanos-receive", None),
            ("kube-prom-prometheus-node-exporter", None),
            ("nvidia-dcgm-exporter", None),
            ("grafana-agent", None),
            ("prometheus-adapter", None),
            ("kube-prom-prometheus-operator", None),
            ("kube-prom-alertmanager", None),
            ("prometheus-pushgateway", None),
            ("vminsert-cluster", None),
            ("vmagent-cluster", None),
            ("kube-prometheus-stack-grafana", "grafana"),
            ("synthetic-vmselect-stack-grafana", "grafana"),
            ("kube-prometheus-stack-prometheus", "prometheus"),
            ("synthetic-prometheus-operated", "prometheus"),
            ("synthetic-prometheus-server", "prometheus"),
            ("synthetic-prometheus-k8s", "prometheus"),
            ("synthetic-thanos-query", "thanos"),
            ("synthetic-thanos-query-frontend", "thanos"),
            ("synthetic-vmselect", "vmselect"),
            ("synthetic-vmsingle", "victoriametrics"),
            ("synthetic-victoria-metrics-single-server", "victoriametrics"),
            ("synthetic-mimir-query-frontend", "mimir"),
            ("synthetic-cortex-querier", "cortex"),
            ("prometheus-operated", "prometheus"),
            ("prometheus-server", "prometheus"),
            ("vmselect-cluster", "vmselect"),
            ("mimir-query-frontend", "mimir"),
            ("kube-prom-grafana", "grafana"),
        ]
        for name, platform in cases:
            with self.subTest(service=name):
                payload = {"items": [{
                    "metadata": {"name": name, "namespace": "monitoring"},
                    "spec": {"ports": [{"port": 9090}]},
                }]}
                endpoints = obs_discovery.parse_kubernetes_services(payload)
                self.assertEqual(
                    [endpoint.platform for endpoint in endpoints],
                    [] if platform is None else [platform],
                )

    def test_https_metadata_and_named_web_port_selection(self) -> None:
        for port in (
            {"name": "https", "port": 8443},
            {"name": "web", "appProtocol": "https", "port": 9443},
        ):
            payload = {"items": [{
                "metadata": {"name": "grafana", "namespace": "monitoring"},
                "spec": {"ports": [port]},
            }]}
            endpoint, = obs_discovery.parse_kubernetes_services(payload)
            self.assertEqual(
                endpoint.url, f"https://grafana.monitoring.svc.cluster.local:{port['port']}"
            )

        payload = {
            "items": [
                {
                    "metadata": {"name": "kube-prom-grafana", "namespace": "monitoring"},
                    "spec": {"ports": [{"name": "metrics", "port": 8080}, {"name": "web", "port": 3000}]},
                },
                {
                    "metadata": {"name": "thanos-query", "namespace": "obs"},
                    "spec": {"ports": [{"port": 10902}]},
                },
                {
                    "metadata": {"name": "postgres", "namespace": "db"},
                    "spec": {"ports": [{"port": 5432}]},
                },
            ]
        }
        endpoints = obs_discovery.parse_kubernetes_services(payload)
        self.assertEqual(
            [(e.url, e.platform) for e in endpoints],
            [
                ("http://kube-prom-grafana.monitoring.svc.cluster.local:3000", "grafana"),
                ("http://thanos-query.obs.svc.cluster.local:10902", "thanos"),
            ],
        )


class DiscoverOrderingTests(unittest.TestCase):
    def test_audit_evidence_ranks_before_local_and_cluster_vantages(self) -> None:
        values = {
            "audit_data": {
                "healthChecks": {"monitoringStack": {"endpoints": ["10.0.0.5:9090"]}}
            }
        }
        services = {
            "items": [{
                "metadata": {"name": "grafana", "namespace": "monitoring"},
                "spec": {"ports": [{"port": 3000}]},
            }]
        }
        result = obs_discovery.discover(
            values, sockets="0.0.0.0:8428\n", processes="", services=services
        )
        self.assertEqual(
            result.urls(),
            [
                "http://10.0.0.5:9090",
                "http://127.0.0.1:8428",
                "http://grafana.monitoring.svc.cluster.local:3000",
            ],
        )
        self.assertEqual(result.source_label(), "audit+sockets+k8s-services")

    def test_duplicate_and_empty_evidence(self) -> None:
        values = {
            "audit_data": {
                "healthChecks": {"monitoringStack": {"endpoints": ["0.0.0.0:9090"]}}
            }
        }
        dedup = obs_discovery.discover(
            values, sockets="0.0.0.0:9090\n", processes="prometheus\n", services={}
        )
        self.assertEqual(dedup.urls(), ["http://127.0.0.1:9090"])
        self.assertEqual(dedup.source_label(), "audit")

        empty = obs_discovery.discover({}, sockets="", processes="", services={})
        self.assertEqual(empty.urls(), [])
        self.assertEqual(empty.source_label(), "none")

    def test_target_budget_cap_and_excluded_vantage_source(self) -> None:
        sockets = "\n".join(f"10.0.0.{index}:9090" for index in range(1, 20))
        capped = obs_discovery.discover(
            {}, sockets=sockets, processes="", services={}, max_targets=3
        )
        self.assertEqual(len(capped.urls()), 3)

        values = {
            "audit_data": {
                "healthChecks": {
                    "monitoringStack": {"endpoints": ["10.0.0.1:9090", "10.0.0.2:3000"]}
                }
            }
        }
        services = {
            "items": [{
                "metadata": {"name": "grafana", "namespace": "monitoring"},
                "spec": {"ports": [{"port": 3000}]},
            }]
        }
        result = obs_discovery.discover(
            values, sockets="", processes="", services=services, max_targets=2
        )
        self.assertEqual(result.source_label(), "audit")
        self.assertEqual(len(result.urls()), 2)
        self.assertIn("grafana", result.platforms)


class InClusterVantageTests(unittest.TestCase):
    def test_unresolvable_service_name_is_set_aside(self) -> None:
        endpoints = [
            obs_discovery.Endpoint(
                "http://prometheus-operated.monitoring.svc.cluster.local:9090",
                "prometheus",
                "k8s-services",
            ),
            obs_discovery.Endpoint(
                "http://grafana.monitoring.svc.cluster.local:3000",
                "grafana",
                "k8s-services",
            ),
        ]
        with mock.patch.object(obs_discovery, "_host_resolves", return_value=False):
            kept, unassessed = obs_discovery.split_unassessed(endpoints)

        self.assertEqual(kept, [])
        self.assertEqual(len(unassessed), 2)
        self.assertEqual(
            unassessed[0].reason,
            "Kubernetes Service name did not resolve from the operator host",
        )

    def test_resolvable_service_name_is_checked_and_dns_cached(self) -> None:
        endpoints = [
            obs_discovery.Endpoint(
                "http://prometheus-operated.monitoring.svc.cluster.local:9090",
                "prometheus",
                "k8s-services",
            ),
            obs_discovery.Endpoint("http://127.0.0.1:3000", "grafana", "sockets"),
        ]
        lookups: list[str] = []

        def resolver(host: str) -> bool:
            lookups.append(host)
            return True

        with mock.patch.object(obs_discovery, "_host_resolves", side_effect=resolver):
            kept, unassessed = obs_discovery.split_unassessed(
                [endpoints[0], endpoints[0], endpoints[1]]
            )
        self.assertEqual(
            [endpoint.url for endpoint in kept],
            [endpoints[0].url, endpoints[0].url, endpoints[1].url],
        )
        self.assertEqual(unassessed, [])
        self.assertEqual(lookups, ["prometheus-operated.monitoring.svc.cluster.local"])


class RemoteVantageTests(unittest.TestCase):
    def test_remote_kubernetes_audit_skips_this_machine(self) -> None:
        values = {
            "audit_data": {
                "healthChecks": {
                    "monitoringStack": {
                        "prometheus": True,
                        "endpoints": ["127.0.0.1:3000", "10.0.0.5:9090"],
                    }
                }
            }
        }
        result = obs_discovery.discover(
            values,
            sockets="0.0.0.0:8428\n",
            processes="",
            services={},
            local_vantage=False,
        )
        self.assertEqual(result.urls(), ["http://10.0.0.5:9090"])
        self.assertIn("prometheus", result.platforms)

    def test_boolean_evidence_depends_on_local_vantage(self) -> None:
        values = {"audit_data": {"healthChecks": {"monitoringStack": {"prometheus": True}}}}
        remote = obs_discovery.discover(values, services={}, local_vantage=False)
        self.assertEqual(remote.urls(), [])
        self.assertEqual(remote.platforms, ("prometheus",))

        local = obs_discovery.discover(values, sockets="", processes="", services={})
        self.assertEqual(local.urls(), ["http://127.0.0.1:9090"])
