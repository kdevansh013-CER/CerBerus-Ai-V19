
"""
CERBERUS AI V19
CENTRAL AI ORCHESTRATOR V1.0.1

Central coordinator for all specialist agents.

READ-ONLY:
No network blocking.
No process termination.
No firewall modification.
No automatic enforcement.
"""

import sys
from pathlib import Path
from datetime import datetime, timezone
from copy import deepcopy


# --------------------------------------------------
# PROJECT ROOT / IMPORT PATH FIX
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# --------------------------------------------------
# IMPORT SPECIALIST COMPONENTS
# --------------------------------------------------

from engines.system_agent_integration import SystemAgentIntegration
from engines.network_agent_integration import NetworkAgentIntegration
from engines.behavior_monitor import BehaviorMonitor
from engines.behavioral_ai_agent import BehavioralAIAgent
from engines.threat_investigator import ThreatInvestigator


# --------------------------------------------------
# CENTRAL AI ORCHESTRATOR
# --------------------------------------------------

class CentralAIOrchestrator:

    VERSION = "1.0.1"

    def __init__(
        self,
        system_integration=None,
        network_integration=None,
        behavior_monitor=None,
        behavioral_agent=None,
        threat_investigator=None
    ):

        self.system_integration = (
            system_integration or SystemAgentIntegration()
        )

        self.network_integration = (
            network_integration or NetworkAgentIntegration()
        )

        self.behavior_monitor = (
            behavior_monitor or BehaviorMonitor()
        )

        self.behavioral_agent = (
            behavioral_agent or BehavioralAIAgent()
        )

        self.threat_investigator = (
            threat_investigator or ThreatInvestigator()
        )

    def create_result(self):

        return {
            "orchestrator": "Cerberus Central AI Orchestrator",
            "version": self.VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "NOT_STARTED",
            "system_report": None,
            "network_report": None,
            "behavioral_report": None,
            "investigation_report": None,
            "errors": [],
            "security_controls": {
                "read_only": True,
                "network_blocking_enabled": False,
                "process_termination_enabled": False,
                "firewall_changes_enabled": False,
                "automatic_enforcement_enabled": False
            }
        }

    @staticmethod
    def create_failure_report(agent_name, error):

        return {
            "agent": agent_name,
            "status": "FAILED",
            "risk_level": "UNKNOWN",
            "observations": [],
            "recommendations": [
                "Review the component error before relying on its results."
            ],
            "errors": [str(error)],
            "controls": {
                "read_only": True,
                "automatic_enforcement_enabled": False
            }
        }

    # --------------------------------------------------
    # SYSTEM AGENT
    # --------------------------------------------------

    def run_system_agent(self, result):

        print("\n[ORCHESTRATOR] Starting System Agent...")

        try:

            integration_result = self.system_integration.run()

            if not isinstance(integration_result, dict):
                raise ValueError("Invalid System Integration result.")

            report = integration_result.get("system_agent_report")

            if not isinstance(report, dict):
                raise ValueError("System Agent report is missing.")

            result["system_report"] = report

            print(
                "[ORCHESTRATOR] System Agent:",
                report.get("status", "UNKNOWN")
            )

        except Exception as error:

            result["errors"].append({
                "stage": "SYSTEM_AGENT",
                "error": str(error)
            })

            result["system_report"] = self.create_failure_report(
                "System Agent", error
            )

            print("[ORCHESTRATOR] System Agent failed:", error)

    # --------------------------------------------------
    # NETWORK AGENT
    # --------------------------------------------------

    def run_network_agent(self, result):

        print("\n[ORCHESTRATOR] Starting Network Agent...")

        try:

            integration_result = self.network_integration.run()

            if not isinstance(integration_result, dict):
                raise ValueError("Invalid Network Integration result.")

            report = integration_result.get("agent_report")

            if not isinstance(report, dict):
                raise ValueError("Network Agent report is missing.")

            result["network_report"] = report

            print(
                "[ORCHESTRATOR] Network Agent:",
                report.get("status", "UNKNOWN")
            )

        except Exception as error:

            result["errors"].append({
                "stage": "NETWORK_AGENT",
                "error": str(error)
            })

            result["network_report"] = self.create_failure_report(
                "Network Agent", error
            )

            print("[ORCHESTRATOR] Network Agent failed:", error)

    # --------------------------------------------------
    # BEHAVIOR MONITOR ADAPTER
    # --------------------------------------------------

    @staticmethod
    def normalize_behavior_event(monitor_event):

        if not isinstance(monitor_event, dict):
            raise ValueError("Invalid Behavior Monitor event.")

        normalized = deepcopy(monitor_event)

        if (
            normalized.get("status") == "SUCCESS"
            and not isinstance(normalized.get("analysis"), dict)
        ):

            normalized["analysis"] = {
                "classification": normalized.get("classification"),
                "prediction": normalized.get("prediction"),
                "raw_decision_score": normalized.get(
                    "raw_decision_score"
                ),
                "anomaly_score": normalized.get("anomaly_score")
            }

        return normalized

    # --------------------------------------------------
    # BEHAVIORAL AI AGENT
    # --------------------------------------------------

    def run_behavioral_agent(self, result):

        print("\n[ORCHESTRATOR] Starting Behavioral AI Agent...")

        try:

            model_result = self.behavior_monitor.load_model()

            if isinstance(model_result, dict):
                model_status = model_result.get("status")
            else:
                model_status = str(model_result)

            if model_status != "SUCCESS":
                raise RuntimeError(
                    "Behavior Monitor model could not be loaded: "
                    + str(model_result)
                )

            monitor_event = self.behavior_monitor.analyze_once()

            normalized_event = self.normalize_behavior_event(
                monitor_event
            )

            report = self.behavioral_agent.analyze_monitor_report(
                normalized_event
            )

            if not isinstance(report, dict):
                raise ValueError("Invalid Behavioral Agent report.")

            result["behavioral_report"] = report

            print(
                "[ORCHESTRATOR] Behavioral AI Agent:",
                report.get("status", "UNKNOWN")
            )

        except Exception as error:

            result["errors"].append({
                "stage": "BEHAVIORAL_AI_AGENT",
                "error": str(error)
            })

            result["behavioral_report"] = self.create_failure_report(
                "Behavioral AI Agent", error
            )

            print("[ORCHESTRATOR] Behavioral AI Agent failed:", error)

    # --------------------------------------------------
    # THREAT INVESTIGATOR
    # --------------------------------------------------

    def run_threat_investigator(self, result):

        print("\n[ORCHESTRATOR] Starting Threat Investigator...")

        try:

            investigation = self.threat_investigator.investigate(
                result.get("system_report"),
                result.get("network_report"),
                result.get("behavioral_report")
            )

            if not isinstance(investigation, dict):
                raise ValueError("Invalid Threat Investigator report.")

            result["investigation_report"] = investigation

            print(
                "[ORCHESTRATOR] Investigation:",
                investigation.get("status", "UNKNOWN")
            )

        except Exception as error:

            result["errors"].append({
                "stage": "THREAT_INVESTIGATOR",
                "error": str(error)
            })

            result["investigation_report"] = {
                "status": "FAILED",
                "priority": "UNKNOWN",
                "incident_level": "INVESTIGATION_FAILED",
                "observations": [],
                "recommendations": [
                    "Review the investigation component."
                ],
                "errors": [str(error)],
                "read_only": True
            }

            print("[ORCHESTRATOR] Threat Investigator failed:", error)

    # --------------------------------------------------
    # OVERALL STATUS
    # --------------------------------------------------

    @staticmethod
    def calculate_overall_status(result):

        reports = [
            result.get("system_report"),
            result.get("network_report"),
            result.get("behavioral_report")
        ]

        investigation = result.get("investigation_report")

        if not isinstance(investigation, dict):
            return "FAILED"

        if investigation.get("status") == "FAILED":
            return "FAILED"

        if not all(isinstance(report, dict) for report in reports):
            return "PARTIAL"

        agents_successful = all(
            report.get("status") == "SUCCESS"
            for report in reports
        )

        investigation_successful = (
            investigation.get("status") == "SUCCESS"
        )

        if agents_successful and investigation_successful:
            return "SUCCESS"

        return "PARTIAL"

    # --------------------------------------------------
    # RUN ALL AGENTS
    # --------------------------------------------------

    def run(self):

        result = self.create_result()

        print("\n" + "=" * 65)
        print("       CERBERUS AI - CENTRAL AI ORCHESTRATOR")
        print("                    VERSION 1.0.1")
        print("=" * 65)

        print("Mode: READ-ONLY")
        print("Network Blocking: DISABLED")
        print("Process Termination: DISABLED")
        print("Firewall Changes: DISABLED")
        print("Automatic Enforcement: DISABLED")

        self.run_system_agent(result)
        self.run_network_agent(result)
        self.run_behavioral_agent(result)
        self.run_threat_investigator(result)

        result["status"] = self.calculate_overall_status(result)

        print("\n[ORCHESTRATOR] All stages completed.")

        return result

    # --------------------------------------------------
    # UNIFIED REPORT
    # --------------------------------------------------

    @staticmethod
    def display_report(result):

        print("\n" + "=" * 65)
        print("          CERBERUS AI - UNIFIED REPORT")
        print("=" * 65)

        print("Overall Status:", result.get("status"))

        reports = [
            ("SYSTEM AGENT", result.get("system_report")),
            ("NETWORK AGENT", result.get("network_report")),
            ("BEHAVIORAL AI AGENT", result.get("behavioral_report")),
            ("THREAT INVESTIGATOR", result.get("investigation_report"))
        ]

        for name, report in reports:

            print("\n---", name, "---")

            if not isinstance(report, dict):
                print("Status: UNAVAILABLE")
                continue

            print("Status:", report.get("status", "UNKNOWN"))
            print("Risk Level:", report.get("risk_level", "NOT PROVIDED"))

            if "classification" in report:
                print("Classification:", report["classification"])

            if "incident_level" in report:
                print("Incident Level:", report["incident_level"])

            for observation in report.get("observations", []):
                print("Observation:", observation)

        print("\n--- SECURITY CONTROLS ---")

        for control, value in result["security_controls"].items():
            print(control + ":", value)

        print("\nErrors:", len(result["errors"]))

        print("\nIMPORTANT:")
        print("An anomaly is not proof of malware.")
        print("No threat-blocking action is performed or claimed.")

        print("=" * 65)


# --------------------------------------------------
# DIRECT EXECUTION
# --------------------------------------------------

if __name__ == "__main__":

    orchestrator = CentralAIOrchestrator()

    final_result = orchestrator.run()

    orchestrator.display_report(final_result)
