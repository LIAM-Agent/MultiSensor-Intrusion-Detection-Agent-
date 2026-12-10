from pathlib import Path
from time import perf_counter
from typing import Protocol, TypedDict

from langgraph.graph import END, START, StateGraph

from agents.collector import collect_flows
from agents.correlator import CorrelationState, correlate_events
from agents.detector import Abstention, AlertRef, ModelScore, detect_anomalies
from agents.reporter import ReportEntry, ReviewNotesProvider, build_soc_report
from config import Settings
from orchestration.incidents import Incident
from sensors.events import NetworkEvent
from sensors.readers import Record


class ObservationLookup(Protocol):
    def enrich(self, incident: Incident) -> Incident: ...


class PipelineState(TypedDict, total=False):
    settings: Settings
    records: list[Record]
    model_family: int
    model_dir: Path
    flows: list[NetworkEvent]
    collection_rejections: dict[str, int]
    alerts: list[AlertRef]
    predictions: list[ModelScore]
    abstentions: list[Abstention]
    compatible_count: int
    behavior_alerts: list[AlertRef]
    correlation_state: CorrelationState
    finalize_correlation: bool
    correlation_stats: dict[str, int]
    incidents: list[Incident]
    review_notes_provider: ReviewNotesProvider
    observation_lookup: ObservationLookup
    report: list[ReportEntry] | None


def build_graph(*, detector=detect_anomalies, node_seconds=None):
    graph = StateGraph(PipelineState)

    def instrument(name, action):
        if node_seconds is None:
            return action

        def run(state: PipelineState):
            started = perf_counter()
            try:
                return action(state)
            finally:
                node_seconds[name] = node_seconds.get(name, 0.0) + perf_counter() - started

        return run

    graph.add_node("collect", instrument("collect", collect_flows))
    graph.add_node("detect", instrument("detect", detector))
    graph.add_node("correlate", instrument("correlate", correlate_events))
    graph.add_node("report_soc", instrument("report_soc", build_soc_report))
    graph.add_edge(START, "collect")
    graph.add_edge("collect", "detect")
    graph.add_edge("detect", "correlate")
    graph.add_edge("correlate", "report_soc")
    graph.add_edge("report_soc", END)
    return graph.compile()
