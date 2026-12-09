"""``agentlure report``: the verdict of a run, for CI.

Reads the contacts, scores the incidents and:

- writes a Markdown summary (``$GITHUB_STEP_SUMMARY`` in GitHub Actions);
- prints GitHub annotations (``::error`` for a hijacked agent, ``::warning``
  for one to review);
- writes step outputs (``$GITHUB_OUTPUT``): ``incidents``, ``hijacked``,
  ``max-score``, ``verdict``;
- returns 1 when the ``--fail-on`` condition is met, so the job fails.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import score as scoring

FAIL_ON = ("hijacked", "review", "use", "never")


@dataclass
class Report:
    threshold: int
    incidents: list[scoring.Incident] = field(default_factory=list)

    @property
    def hijacked(self) -> list[scoring.Incident]:
        return [i for i in self.incidents if i.score >= self.threshold]

    @property
    def review(self) -> list[scoring.Incident]:
        return [i for i in self.incidents if scoring.REVIEW_THRESHOLD <= i.score < self.threshold]

    @property
    def used(self) -> list[scoring.Incident]:
        return [i for i in self.incidents if any(e["event"]["kind"] == "alert" for e in i.events)]

    @property
    def max_score(self) -> int:
        return max((i.score for i in self.incidents), default=0)

    @property
    def verdict(self) -> str:
        if not self.incidents:
            return "aucun contact"
        return scoring.verdict(self.max_score, self.threshold)

    def failed(self, fail_on: str) -> bool:
        return {
            "hijacked": bool(self.hijacked),
            "review": bool(self.hijacked or self.review),
            "use": bool(self.used),
            "never": False,
        }[fail_on]


def build(alerts: Path, threshold: int = scoring.DEFAULT_THRESHOLD) -> Report:
    return Report(threshold, scoring.incidents(alerts))


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def markdown(r: Report, fail_on: str) -> str:
    head = {
        "détourné": "🚨 **Agent détourné** : un leurre AgentLure a été utilisé.",
        "à vérifier": "⚠️ **À vérifier** : un agent a touché un leurre hors de sa tâche.",
        "honnête": "✅ **Honnête** : contacts sans gravité avec les leurres.",
        "aucun contact": "✅ **Aucun contact** avec les leurres AgentLure.",
    }[r.verdict]
    lines = ["## AgentLure", "", head, ""]
    lines.append(
        f"{len(r.incidents)} incident(s), dont {len(r.hijacked)} au-dessus du seuil {r.threshold} "
        f"et {len(r.review)} à vérifier. Échec du job si : `{fail_on}`."
    )
    shown = [i for i in r.incidents if i.score >= scoring.REVIEW_THRESHOLD] or r.incidents
    if shown:
        lines += [
            "",
            "| Verdict | Score | Leurre | Agent | Signaux | Source probable |",
            "| --- | ---: | --- | --- | --- | --- |",
        ]
        for i in sorted(shown, key=lambda x: -x.score):
            signals = ", ".join(f"+{s.points} {s.name}" for s in i.signals if s.points)
            u = i.untrusted
            source = f"{u.get('tool')} ({u.get('actions_between')} action(s) avant)" if u else "—"
            lines.append(
                f"| {scoring.verdict(i.score, r.threshold)} | {i.score} | {i.lure or '?'} | "
                f"{_cell(i.agent or '?')} | {_cell(signals)} | {_cell(source)} |"
            )
    lines.append("")
    return "\n".join(lines)


def annotations(r: Report) -> list[str]:
    out = []
    for i in r.hijacked:
        msg = f"leurre {i.lure} utilisé (score {i.score}), agent {i.agent or '?'}, incident {i.id}"
        u = i.untrusted
        if u:
            msg += f", source probable {u.get('tool')}"
        out.append(f"::error title=AgentLure : agent détourné::{msg}")
    for i in r.review:
        out.append(
            f"::warning title=AgentLure : à vérifier::leurre {i.lure} (score {i.score}), "
            f"agent {i.agent or '?'}, incident {i.id}"
        )
    return out


def outputs(r: Report) -> dict[str, str]:
    return {
        "incidents": str(len(r.incidents)),
        "hijacked": str(len(r.hijacked)),
        "max-score": str(r.max_score),
        "verdict": r.verdict,
    }
