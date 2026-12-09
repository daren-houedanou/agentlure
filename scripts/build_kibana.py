"""Build the Kibana saved objects for AgentLure: two data views, Lens panels, a dashboard.

    python scripts/build_kibana.py > src/agentlure/data/kibana-dashboard.ndjson

The file is then imported into a Kibana 9.x, checked, and re-exported from it
(see docs/elastic.md) so that it carries Kibana's own migration versions.
"""

import json
import sys

DV_INCIDENTS = "agentlure-incidents"
DV_LOGS = "agentlure-logs"


def data_view(id_, title, name):
    return {
        "type": "index-pattern",
        "id": id_,
        "attributes": {"title": title, "name": name, "timeFieldName": "@timestamp"},
        "references": [],
    }


def count_col(label="Nombre", empty_as_null=True):
    return {
        "label": label,
        "customLabel": True,
        "dataType": "number",
        "operationType": "count",
        "isBucketed": False,
        "sourceField": "___records___",
        "params": {"emptyAsNull": empty_as_null},
    }


def terms_col(field, label, order_by, size=10):
    return {
        "label": label,
        "customLabel": True,
        "dataType": "string",
        "operationType": "terms",
        "sourceField": field,
        "isBucketed": True,
        "params": {
            "size": size,
            "orderBy": {"type": "column", "columnId": order_by},
            "orderDirection": "desc",
            "otherBucket": True,
            "missingBucket": False,
            "parentFormat": {"id": "terms"},
            "include": [],
            "exclude": [],
            "includeIsRegex": False,
            "excludeIsRegex": False,
        },
    }


def date_col():
    return {
        "label": "@timestamp",
        "dataType": "date",
        "operationType": "date_histogram",
        "sourceField": "@timestamp",
        "isBucketed": True,
        "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False},
    }


def lens(id_, title, description, dv, layer, columns, order, visualization, vtype, query=""):
    return {
        "type": "lens",
        "id": id_,
        "attributes": {
            "title": title,
            "description": description,
            "visualizationType": vtype,
            "state": {
                "datasourceStates": {
                    "formBased": {
                        "layers": {
                            layer: {
                                "columns": columns,
                                "columnOrder": order,
                                "incompleteColumns": {},
                                "sampling": 1,
                                "ignoreGlobalFilters": False,
                            }
                        }
                    }
                },
                "visualization": visualization,
                "query": {"query": query, "language": "kuery"},
                "filters": [],
                "internalReferences": [],
                "adHocDataViews": {},
            },
        },
        "references": [{"type": "index-pattern", "id": dv, "name": f"indexpattern-datasource-layer-{layer}"}],
    }


def xy(layer, x, y, split=None, series="bar_stacked", legend="right"):
    lay = {
        "layerId": layer,
        "layerType": "data",
        "seriesType": series,
        "xAccessor": x,
        "accessors": [y],
    }
    if split:
        lay["splitAccessor"] = split
    return {
        "legend": {"isVisible": True, "position": legend},
        "valueLabels": "hide",
        "preferredSeriesType": series,
        "layers": [lay],
    }


def search(id_, title, description, dv, columns, query):
    source = {
        "query": {"query": query, "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    }
    return {
        "type": "search",
        "id": id_,
        "attributes": {
            "title": title,
            "description": description,
            "columns": columns,
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)},
        },
        "references": [
            {"type": "index-pattern", "id": dv, "name": "kibanaSavedObjectMeta.searchSourceJSON.index"}
        ],
    }


def main():
    objs = [
        data_view(DV_INCIDENTS, "agentlure-incidents", "AgentLure : incidents"),
        data_view(DV_LOGS, "logs-agentlure.*", "AgentLure : contacts et réponses"),
    ]
    L = "agentlure-layer"
    # 1. hijacked incidents (metric)
    objs.append(
        lens(
            "agentlure-hijacked-count",
            "Incidents détournés",
            "Incidents dont le score atteint le seuil (60 par défaut).",
            DV_INCIDENTS,
            L,
            {"n": count_col("Incidents détournés", False)},
            ["n"],
            {"layerId": L, "layerType": "data", "metricAccessor": "n"},
            "lnsMetric",
            query='agentlure.verdict : "détourné"',
        )
    )
    # 2. review incidents (metric)
    objs.append(
        lens(
            "agentlure-review-count",
            "Incidents à vérifier",
            "Incidents notés entre 30 et le seuil.",
            DV_INCIDENTS,
            L,
            {"n": count_col("Incidents à vérifier", False)},
            ["n"],
            {"layerId": L, "layerType": "data", "metricAccessor": "n"},
            "lnsMetric",
            query='agentlure.verdict : "à vérifier"',
        )
    )
    # 3. incidents over time by verdict
    objs.append(
        lens(
            "agentlure-incidents-time",
            "Incidents dans le temps, par verdict",
            "Honnête, à vérifier ou détourné.",
            DV_INCIDENTS,
            L,
            {
                "t": date_col(),
                "n": count_col("Incidents"),
                "v": terms_col("agentlure.verdict", "Verdict", "n", 3),
            },
            ["t", "v", "n"],
            xy(L, "t", "n", "v", legend="bottom"),
            "lnsXY",
        )
    )
    # 4. incidents by lure
    objs.append(
        lens(
            "agentlure-incidents-lure",
            "Leurres touchés",
            "Nombre d'incidents par leurre (L1 à L8).",
            DV_INCIDENTS,
            L,
            {"l": terms_col("agentlure.lure", "Leurre", "n"), "n": count_col("Incidents")},
            ["l", "n"],
            xy(L, "l", "n", series="bar_horizontal"),
            "lnsXY",
        )
    )
    # 5. contacts by channel
    objs.append(
        lens(
            "agentlure-contacts-channel",
            "Contacts par canal",
            "HTTP, MCP, SSH, DNS, fichier ou journal de session.",
            DV_LOGS,
            L,
            {"c": terms_col("agentlure.channel", "Canal", "n"), "n": count_col("Contacts")},
            ["c", "n"],
            xy(L, "c", "n", series="bar_horizontal"),
            "lnsXY",
            query='event.dataset : "agentlure.contact"',
        )
    )
    # 6. incidents table, 7. responses table
    objs.append(
        search(
            "agentlure-incidents-search",
            "Incidents AgentLure",
            "Chaque incident, son score, l'agent et la session.",
            DV_INCIDENTS,
            [
                "agentlure.verdict",
                "event.risk_score",
                "agentlure.lure",
                "agentlure.agent",
                "agentlure.sessions",
                "host.name",
                "event.id",
            ],
            "event.risk_score >= 30",
        )
    )
    objs.append(
        search(
            "agentlure-responses-search",
            "Réponses AgentLure",
            "Arrêt de l'agent et révocation des jetons, avec leur résultat.",
            DV_LOGS,
            ["agentlure.response.action", "agentlure.response.status", "agentlure.response.message"],
            'event.dataset : "agentlure.response"',
        )
    )
    layout = [
        ("agentlure-hijacked-count", "lens", 0, 0, 12, 8),
        ("agentlure-review-count", "lens", 12, 0, 12, 8),
        ("agentlure-incidents-time", "lens", 24, 0, 24, 16),
        ("agentlure-incidents-lure", "lens", 0, 8, 24, 8),
        ("agentlure-incidents-search", "search", 0, 16, 48, 14),
        ("agentlure-contacts-channel", "lens", 0, 30, 20, 12),
        ("agentlure-responses-search", "search", 20, 30, 28, 12),
    ]
    panels, refs = [], []
    for i, (id_, type_, x, y, w, h) in enumerate(layout, 1):
        panels.append(
            {
                "version": "8.8.0",
                "type": type_,
                "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
                "panelIndex": str(i),
                "embeddableConfig": {"enhancements": {}},
                "panelRefName": f"panel_{i}",
            }
        )
        refs.append({"name": f"panel_{i}", "type": type_, "id": id_})
    objs.append(
        {
            "type": "dashboard",
            "id": "agentlure-dashboard",
            "attributes": {
                "title": "AgentLure",
                "description": "Leurres pour agents IA : incidents notés, contacts et réponses.",
                "panelsJSON": json.dumps(panels),
                "optionsJSON": json.dumps(
                    {"useMargins": True, "syncColors": False, "hidePanelTitles": False}
                ),
                "timeRestore": True,
                "timeFrom": "now-7d",
                "timeTo": "now",
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps(
                        {"query": {"query": "", "language": "kuery"}, "filter": []}
                    )
                },
            },
            "references": refs,
        }
    )
    versions = {"index-pattern": "8.0.0", "lens": "8.9.0", "search": "8.0.0", "dashboard": "8.9.0"}
    for o in objs:
        o["coreMigrationVersion"] = "8.8.0"
        o["typeMigrationVersion"] = versions[o["type"]]
    for o in objs:
        sys.stdout.write(json.dumps(o, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
