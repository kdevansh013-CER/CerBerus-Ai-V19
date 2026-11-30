
"""
CERBERUS AI V19
CHATBOT AGENT INTEGRATION V1.6

V1.4 IMPROVEMENTS:
- Reject missing or unsuccessful agent reports as incomplete.
- Require successful orchestrator status and zero reported errors.
- Preserve the chatbot engine answer_source label.
- Attach formatter output to validation-failure responses.

FIX:
- Correct read-only validation.
- Verify security_controls directly.
- Do not require an additional top-level read_only_mode_verified field.

FEATURES:
- Live report refresh before every question.
- Deterministic telemetry extraction.
- Local Ollama explanations.
- Four-agent integration.
- Strict read-only operation.
"""

import json
import sys
from pathlib import Path


# ==================================================
# PROJECT PATH
# ==================================================

def find_project_root():
    """
    Locate the Cerberus AI project root.

    Supports both:
    1. Running this file from the project's engines folder.
    2. Running a downloaded copy directly from Downloads/VS Code.

    A candidate is accepted only if the expected project modules exist.
    """

    expected_files = (
        Path("engines") / "central_ai_orchestrator.py",
        Path("engines") / "central_chatbot_engine.py",
        Path("engines") / "assistant_response_formatter.py",
    )

    candidates = []

    # First inspect this script's directory and its parents.
    script_path = Path(__file__).resolve()
    candidates.extend([script_path.parent, *script_path.parents])

    # Then inspect the current working directory and its parents.
    cwd = Path.cwd().resolve()
    candidates.extend([cwd, *cwd.parents])

    # Known default project location on this Windows setup.
    candidates.append(
        Path.home() / "Desktop" / "Cerberus Ai (Version)" / "Cerberus AI V18"
    )

    checked = set()
    for candidate in candidates:
        try:
            candidate = candidate.resolve()
        except OSError:
            continue

        if candidate in checked:
            continue
        checked.add(candidate)

        if all((candidate / relative).is_file() for relative in expected_files):
            return candidate

    searched = "\n".join(f" - {item}" for item in checked)
    raise FileNotFoundError(
        "Could not locate the Cerberus AI project root. "
        "Expected these files under an 'engines' folder: "
        "central_ai_orchestrator.py, central_chatbot_engine.py, "
        "assistant_response_formatter.py.\\n"
        "Searched locations:\\n" + searched
    )


PROJECT_ROOT = find_project_root()

# Put the project root first so imports resolve to this project's modules.
project_root_string = str(PROJECT_ROOT)
if project_root_string in sys.path:
    sys.path.remove(project_root_string)
sys.path.insert(0, project_root_string)


# ==================================================
# PROJECT IMPORTS
# ==================================================

from engines.central_ai_orchestrator import CentralAIOrchestrator
from engines.central_chatbot_engine import CentralChatbotEngine
from engines.assistant_response_formatter import AssistantResponseFormatter


# ==================================================
# CHATBOT AGENT INTEGRATION
# ==================================================

class ChatbotAgentIntegration:

    VERSION = "1.6"

    def __init__(self):

        self.orchestrator = CentralAIOrchestrator()
        self.chatbot = CentralChatbotEngine()
        self.formatter = AssistantResponseFormatter()
        self.last_context = None

    # ==================================================
    # BUILT-IN CERBERUS PRODUCT IDENTITY
    # ==================================================

    @staticmethod
    def answer_product_identity(question):
        """
        Answer core Cerberus AI identity questions deterministically.
        This prevents the local language model from inventing a different
        company, product category, ownership, or unimplemented features.
        """

        q = " ".join(question.lower().strip().split())
        q = q.replace("?", "").replace("!", "").replace(".", "")

        identity_questions = {
            "what is cerberus ai",
            "whats cerberus ai",
            "what's cerberus ai",
            "tell me about cerberus ai",
            "explain cerberus ai",
            "describe cerberus ai",
            "what does cerberus ai do",
            "what is cerberus",
            "tell me about cerberus",
        }

        if q not in identity_questions:
            return None

        return (
            "Cerberus AI is a lightweight, privacy-focused, local-first "
            "desktop cybersecurity platform being developed to monitor "
            "system and network activity and identify unusual behaviour "
            "using local AI. Its V18 foundation includes three components: "
            "System Vitals, Network Watchdog, and a Local AI Brain. Its V19 "
            "architecture adds four specialised agents coordinated by a "
            "Central AI Orchestrator, with one Central AI Assistant that "
            "explains their reports. The current monitoring workflow is "
            "read-only: network blocking, process termination, firewall "
            "changes, and automatic enforcement are disabled. Cerberus AI "
            "is not being presented as a SIEM product. Features not yet "
            "implemented should be described as planned, not available."
        )

    # ==================================================
    # SAFE HELPERS
    # ==================================================

    @staticmethod
    def get_dict(data, key):

        if not isinstance(data, dict):
            return {}

        value = data.get(key)

        return value if isinstance(value, dict) else {}

    @staticmethod
    def get_list(data, key):

        if not isinstance(data, dict):
            return []

        value = data.get(key)

        return value if isinstance(value, list) else []

    @staticmethod
    def format_value(value):

        if value is None:
            return "NOT PROVIDED"

        if isinstance(value, float):
            return f"{value:.1f}"

        return str(value)

    @staticmethod
    def report_is_successful(report):

        return (
            isinstance(report, dict)
            and str(report.get("status", "")).upper() == "SUCCESS"
        )

    def attach_formatted_response(self, question, result, context):
        """Add dashboard-ready formatting without replacing the raw answer."""

        if not isinstance(result, dict):
            result = {
                "status": "FAILED",
                "answer": "The assistant returned an invalid response."
            }

        formatted = self.formatter.format_response(
            question=question,
            assistant_result=result,
            live_context=context
        )

        result["formatted_response"] = formatted
        result["formatter_version"] = self.formatter.VERSION
        return result

    # ==================================================
    # COLLECT LIVE REPORTS
    # ==================================================

    def collect_live_context(self):

        print("\n[INTEGRATION] Refreshing live agent reports...")

        result = self.orchestrator.run()

        if not isinstance(result, dict):

            return {
                "status": "FAILED",
                "error": "Invalid orchestrator result.",
                "live_agent_reports_available": False
            }

        system_report = result.get("system_report", {})
        network_report = result.get("network_report", {})
        behavioral_report = result.get("behavioral_report", {})
        investigation_report = result.get("investigation_report", {})

        agents = {
            "System Agent": system_report,
            "Network Agent": network_report,
            "Behavioral AI Agent": behavioral_report,
            "Threat Investigator": investigation_report
        }

        # A missing report must not be mistaken for an available report.
        reports_available = all(
            isinstance(report, dict) and bool(report)
            for report in agents.values()
        )

        # --------------------------------------------------
        # V1.2.1 READ-ONLY VALIDATION FIX
        # --------------------------------------------------

        security_controls = self.get_dict(
            result,
            "security_controls"
        )

        read_only_verified = (
            security_controls.get("read_only") is True
            and security_controls.get("network_blocking_enabled") is False
            and security_controls.get("process_termination_enabled") is False
            and security_controls.get("firewall_changes_enabled") is False
            and security_controls.get("automatic_enforcement_enabled") is False
        )

        orchestrator_success = (
            str(result.get("status", "")).upper() == "SUCCESS"
        )

        errors = result.get("errors", [])

        if not isinstance(errors, list):
            errors = ["Invalid orchestrator error field."]

        all_agents_successful = all(
            self.report_is_successful(report)
            for report in agents.values()
        )

        context_status = (
            reports_available
            and all_agents_successful
            and read_only_verified
            and orchestrator_success
            and not errors
        )

        context = {
            "source": "CERBERUS_AI_CENTRAL_ORCHESTRATOR",
            "integration_version": self.VERSION,
            "integration_status": (
                "SUCCESS" if context_status else "INCOMPLETE"
            ),
            "orchestrator_status": result.get("status", "UNKNOWN"),
            "report_timestamp": result.get("timestamp"),
            "live_agent_reports_available": reports_available,
            "all_agent_reports_successful": all_agents_successful,
            "agents": agents,
            "security_controls": security_controls,
            "read_only_mode_verified": read_only_verified,
            "errors": errors
        }

        self.last_context = context

        print("\n[INTEGRATION] Collection finished.")
        print("Integration Status:", context["integration_status"])
        print("Agent Reports:", len(agents))
        print("Read-Only Verified:", read_only_verified)
        print("Errors:", len(errors))

        return context

    # ==================================================
    # DETERMINISTIC ANSWERS
    # ==================================================

    def answer_deterministically(self, question, context):

        q = question.lower()

        agents = self.get_dict(context, "agents")

        system = self.get_dict(agents, "System Agent")
        network = self.get_dict(agents, "Network Agent")
        behavioral = self.get_dict(agents, "Behavioral AI Agent")
        investigator = self.get_dict(agents, "Threat Investigator")

        # --------------------------------------------------
        # EXIT INSTRUCTIONS
        # --------------------------------------------------

        if (
            "how to exit" in q
            or "how do i exit" in q
            or "how do i close" in q
            or "close chatbot" in q
            or "exit chatbot" in q
        ):

            return (
                "Type 'exit' or 'quit' and press Enter "
                "to close the Cerberus AI assistant."
            )

        # --------------------------------------------------
        # SECURITY ACTION QUESTIONS
        # --------------------------------------------------

        enforcement_terms = (
            "blocked",
            "blocking",
            "terminated",
            "termination",
            "firewall",
            "quarantined",
            "security action",
            "enforcement"
        )

        if any(term in q for term in enforcement_terms):

            if context.get("read_only_mode_verified") is True:

                return (
                    "The latest orchestrator run verified read-only mode. "
                    "Network blocking, process termination, firewall changes "
                    "and automatic enforcement are disabled. "
                    "No such enforcement action was performed by this run. "
                    "This report does not establish whether an action "
                    "occurred outside this integration or in the past."
                )

            return (
                "The security-control state could not be verified. "
                "I cannot claim that Cerberus AI blocked or changed anything."
            )

        # --------------------------------------------------
        # SYSTEM METRICS
        # --------------------------------------------------

        metrics = self.get_dict(system, "metrics")

        asks_cpu = (
            "cpu" in q
            or "processor usage" in q
        )

        asks_ram = (
            "ram" in q
            or "memory usage" in q
            or "memory percentage" in q
        )

        asks_processes = "process" in q
        asks_threads = "thread" in q

        asks_cores = (
            "logical core" in q
            or "cpu core" in q
            or "number of cores" in q
        )

        if any((
            asks_cpu,
            asks_ram,
            asks_processes,
            asks_threads,
            asks_cores
        )):

            if not self.report_is_successful(system):

                return (
                    "The latest System Agent report is not marked SUCCESS. "
                    "Verified system metrics are unavailable."
                )

            answers = []

            if asks_cpu:

                value = metrics.get("cpu_usage_percent")

                answers.append(
                    f"CPU usage: {self.format_value(value)}%"
                )

            if asks_ram:

                value = metrics.get("memory_usage_percent")

                answers.append(
                    f"RAM usage: {self.format_value(value)}%"
                )

            if asks_processes:

                value = metrics.get("process_count")

                answers.append(
                    f"Process count: {self.format_value(value)}"
                )

            if asks_threads:

                value = metrics.get("total_threads")

                answers.append(
                    f"Total threads: {self.format_value(value)}"
                )

            if asks_cores:

                value = metrics.get("logical_cpu_cores")

                answers.append(
                    f"Logical CPU cores: {self.format_value(value)}"
                )

            answers.append(
                "These values come from the latest System Agent snapshot."
            )

            return ". ".join(answers) + "."

        # --------------------------------------------------
        # NETWORK METRICS
        # --------------------------------------------------

        network_terms = (
            "network",
            "connection",
            "connections",
            "tcp",
            "udp",
            "socket"
        )

        if any(term in q for term in network_terms):

            if not self.report_is_successful(network):

                return (
                    "The latest Network Agent report is not marked SUCCESS."
                )

            summary = self.get_dict(network, "network_summary")

            total = summary.get("total_connections")
            monitored = summary.get("monitored_connections")
            tcp = summary.get("tcp_connections")
            udp = summary.get("udp_connections")
            valid = summary.get("valid_records")
            invalid = summary.get("invalid_records")

            answers = ["Latest Network Agent report:"]

            if total is not None:
                answers.append(
                    f"{total} connections were discovered"
                )
            else:
                answers.append(
                    "Total discovered connections: NOT PROVIDED"
                )

            if monitored is not None:
                answers.append(
                    f"{monitored} records were returned for monitoring"
                )
            else:
                answers.append(
                    "Monitored records: NOT PROVIDED"
                )

            if tcp is not None:
                answers.append(f"TCP connections: {tcp}")

            if udp is not None:
                answers.append(f"UDP connections: {udp}")

            if valid is not None:
                answers.append(f"Valid records: {valid}")

            if invalid is not None:
                answers.append(f"Invalid records: {invalid}")

            answers.append(
                "Analysis applies only to returned records. "
                "Connection counts alone are not a threat verdict."
            )

            return ". ".join(answers)

        # --------------------------------------------------
        # BEHAVIORAL AI
        # --------------------------------------------------

        behavioral_terms = (
            "behavior",
            "behaviour",
            "anomaly",
            "anomalies",
            "behavioral ai",
            "behavioural ai",
            "local ai brain",
            "isolation forest"
        )

        if any(term in q for term in behavioral_terms):

            if not self.report_is_successful(behavioral):

                return (
                    "The latest Behavioral AI Agent report "
                    "is not marked SUCCESS."
                )

            classification = behavioral.get(
                "classification",
                "NOT PROVIDED"
            )

            risk = behavioral.get(
                "risk_level",
                "NOT PROVIDED"
            )

            observations = self.get_list(
                behavioral,
                "observations"
            )

            recommendations = self.get_list(
                behavioral,
                "recommendations"
            )

            answer = (
                f"Behavioral AI classification: {classification}. "
                f"Reported risk level: {risk}."
            )

            if observations:

                answer += (
                    " Observations: "
                    + "; ".join(str(item) for item in observations)
                    + "."
                )

            if recommendations:

                answer += (
                    " Recommendations: "
                    + "; ".join(str(item) for item in recommendations)
                    + "."
                )

            answer += (
                " An anomaly means behaviour differs from the learned "
                "baseline. It is not proof of malware."
            )

            return answer

        # --------------------------------------------------
        # THREAT INVESTIGATOR
        # --------------------------------------------------

        investigator_terms = (
            "investigator",
            "investigation",
            "incident",
            "priority",
            "overall report",
            "threat report",
            "agent findings",
            "what did the agents find"
        )

        if any(term in q for term in investigator_terms):

            if not self.report_is_successful(investigator):

                return (
                    "The latest Threat Investigator report "
                    "is not marked SUCCESS."
                )

            incident = investigator.get(
                "incident_level",
                "NOT PROVIDED"
            )

            priority = investigator.get(
                "investigation_priority",
                "NOT PROVIDED"
            )

            observations = self.get_list(
                investigator,
                "observations"
            )

            recommendations = self.get_list(
                investigator,
                "recommendations"
            )

            answer = (
                f"Threat Investigator incident level: {incident}. "
                f"Investigation priority: {priority}."
            )

            if observations:

                answer += (
                    " Observations: "
                    + "; ".join(str(item) for item in observations)
                    + "."
                )

            if recommendations:

                answer += (
                    " Recommendations: "
                    + "; ".join(str(item) for item in recommendations)
                    + "."
                )

            answer += (
                " This investigation result does not independently "
                "confirm malware or compromise."
            )

            return answer

        # --------------------------------------------------
        # OVERALL AGENT STATUS
        # --------------------------------------------------

        if (
            "live status" in q
            or "agent status" in q
            or "all agents" in q
            or "overall status" in q
        ):

            if not context.get("live_agent_reports_available"):

                return "Live agent reports are not fully available."

            return (
                "Latest agent statuses: "
                f"System Agent: {system.get('status', 'UNKNOWN')}; "
                f"Network Agent: {network.get('status', 'UNKNOWN')}; "
                f"Behavioral AI Agent: "
                f"{behavioral.get('status', 'UNKNOWN')}; "
                f"Threat Investigator: "
                f"{investigator.get('status', 'UNKNOWN')}. "
                "A successful report means the agent executed successfully. "
                "It does not mean the computer is malware-free."
            )

        return None

    # ==================================================
    # ASK WITH LIVE CONTEXT
    # ==================================================

    def ask_with_live_context(self, question):

        if not isinstance(question, str) or not question.strip():

            return {
                "status": "INVALID_INPUT",
                "answer": "Please enter a valid question."
            }

        question = question.strip()

        # Product identity is fixed project knowledge, not a generative guess.
        # It does not require live telemetry to answer correctly.
        product_answer = self.answer_product_identity(question)
        if product_answer is not None:
            result = {
                "status": "SUCCESS",
                "version": self.VERSION,
                "model": "Built-in Cerberus Product Knowledge",
                "answer": product_answer,
                "local_processing": True,
                "live_agent_reports_connected": False,
                "answer_source": "BUILT_IN_PRODUCT_KNOWLEDGE",
                "read_only_verified": True,
                "security_enforcement": "DISABLED",
                "error": None
            }
            return self.attach_formatted_response(
                question,
                result,
                self.last_context or {}
            )

        context = self.collect_live_context()

        if context.get("read_only_mode_verified") is not True:

            result = {
                "status": "SECURITY_VALIDATION_FAILED",
                "version": self.VERSION,
                "answer": (
                    "Read-only security controls could not be verified. "
                    "Live report answers are disabled."
                ),
                "local_processing": True,
                "live_agent_reports_connected": False,
                "answer_source": "SECURITY_VALIDATION",
                "read_only_verified": False,
                "security_enforcement": "NOT_PERFORMED",
                "error": None
            }

            return self.attach_formatted_response(
                question,
                result,
                context
            )

        if context.get("integration_status") != "SUCCESS":

            result = {
                "status": "CONTEXT_UNAVAILABLE",
                "version": self.VERSION,
                "answer": (
                    "The latest orchestrator collection is incomplete. "
                    "The assistant will not present incomplete agent data "
                    "as a verified live report. Check the agent statuses "
                    "and orchestrator errors, then try again."
                ),
                "local_processing": True,
                "live_agent_reports_connected": False,
                "answer_source": "LIVE_CONTEXT_VALIDATION",
                "read_only_verified": True,
                "security_enforcement": "DISABLED",
                "error": context.get("errors", [])
            }

            return self.attach_formatted_response(
                question,
                result,
                context
            )

        # Exact report questions are answered by Python.
        deterministic_answer = self.answer_deterministically(
            question,
            context
        )

        if deterministic_answer is not None:

            result = {
                "status": "SUCCESS",
                "version": self.VERSION,
                "model": "Python Deterministic Report Engine",
                "answer": deterministic_answer,
                "local_processing": True,
                "live_agent_reports_connected": True,
                "answer_source": "VERIFIED_AGENT_REPORT_FIELDS",
                "read_only_verified": True,
                "security_enforcement": "DISABLED",
                "error": None
            }

            return self.attach_formatted_response(
                question,
                result,
                context
            )

        # General questions go to local Ollama.
        original_prompt = self.chatbot.system_prompt

        live_context_json = json.dumps(
            context,
            indent=2,
            ensure_ascii=False
        )

        live_instructions = """

CURRENT CERBERUS AI V19 STATUS:

The Central AI Assistant is connected to live agent reports.
Reports are refreshed before each question.

The JSON below contains the latest collected reports.
Use only values present in this context.
Never invent missing metrics or risk levels.

Network total_connections means discovered connections.
Network monitored_connections means records returned for analysis.

An anomaly is not proof of malware.
Read-only mode has been verified.
No network blocking, process termination, firewall changes,
or automatic enforcement are enabled.

The chatbot integration is now connected to live agent reports.
Do not describe this integration as a future feature.

LATEST LIVE AGENT CONTEXT:
"""

        try:

            self.chatbot.system_prompt = (
                original_prompt
                + "\n\n"
                + live_instructions
                + "\n"
                + live_context_json
            )

            result = self.chatbot.ask(question)

        finally:

            self.chatbot.system_prompt = original_prompt

        if not isinstance(result, dict):

            result = {
                "status": "FAILED",
                "answer": "The chatbot returned an invalid response."
            }

        result["version"] = self.VERSION
        result["live_agent_reports_connected"] = True
        result["read_only_verified"] = True
        result["security_enforcement"] = "DISABLED"

        # Preserve the chatbot engine's source label. In particular,
        # built-in product-knowledge answers must not be mislabeled as Ollama.
        if not result.get("answer_source"):
            result["answer_source"] = "LOCAL_OLLAMA_WITH_LIVE_CONTEXT"

        return self.attach_formatted_response(
            question,
            result,
            context
        )

    # ==================================================
    # DISPLAY RESPONSE
    # ==================================================

    def display_response(self, result):

        print("\n" + "=" * 65)
        print("          CERBERUS AI - CENTRAL AI ASSISTANT")
        print("=" * 65)

        print("Integration Version:", self.VERSION)
        print("Status:", result.get("status"))

        print(
            "Live Agent Reports:",
            result.get("live_agent_reports_connected", False)
        )

        print(
            "Read-Only Verified:",
            result.get("read_only_verified", False)
        )

        print(
            "Answer Source:",
            result.get("answer_source", "NOT PROVIDED")
        )

        print("\nCerberus AI:")

        print(
            result.get("answer")
            or result.get("error")
            or "No response available."
        )

        print("=" * 65)

    # ==================================================
    # CHAT LOOP
    # ==================================================

    def chat_loop(self):

        print("\n" + "=" * 65)
        print("       CERBERUS AI - CENTRAL AI ASSISTANT")
        print("                   VERSION 1.6")
        print("=" * 65)

        print("Model:", self.chatbot.model)
        print("Processing: LOCAL")
        print("Product Knowledge: ENABLED")
        print("Live Agent Reports: ENABLED")
        print("Report Refresh: BEFORE EACH QUESTION")
        print("Deterministic Telemetry: ENABLED")
        print("Read-Only Validation: ENABLED")
        print("Security Enforcement: DISABLED")

        print("\nType 'exit' or 'quit' to close the assistant.")

        while True:

            try:

                question = input("\nYou: ").strip()

                if question.lower() in {"exit", "quit"}:

                    print("\nCerberus AI assistant closed.")
                    break

                if not question:
                    print("Please enter a question.")
                    continue

                result = self.ask_with_live_context(question)

                self.display_response(result)

            except KeyboardInterrupt:

                print("\n\nCerberus AI assistant interrupted.")
                break

            except Exception as error:

                print("\n[ASSISTANT ERROR]", str(error))
                print("Read-only security mode remains required.")


# ==================================================
# MAIN
# ==================================================

def main():

    assistant = ChatbotAgentIntegration()
    assistant.chat_loop()


if __name__ == "__main__":
    main()
