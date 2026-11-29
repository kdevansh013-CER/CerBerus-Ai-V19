
"""
CERBERUS AI V19
CENTRAL CHATBOT ENGINE V1.1
PRODUCT-AWARE EDITION

Purpose:
- Connect to local Ollama.
- Use llama3.2:3b.
- Understand Cerberus AI's actual identity and architecture.
- Distinguish implemented, in-development and planned features.
- Answer general and Cerberus-related questions.

Privacy:
- Localhost API only.
- No cloud AI calls.
- No system modifications.
- No security enforcement.
"""

import json
import urllib.request
import urllib.error


class CentralChatbotEngine:

    VERSION = "1.1"

    CERBERUS_PRODUCT_KNOWLEDGE = """
CERBERUS AI - OFFICIAL PRODUCT KNOWLEDGE

1. PRODUCT IDENTITY

Cerberus AI is a lightweight, privacy-focused, local-first,
AI-powered desktop cybersecurity platform.

Its purpose is to monitor computer activity, analyse system
and network information, identify unusual behaviour, and
present understandable security reports to users.

It prioritises local processing, privacy, transparency,
and efficient use of computer resources.

Do not describe Cerberus AI as a mythological character.
It is the name of a cybersecurity software project.

2. V18 CORE ARCHITECTURE

Cerberus AI V18 contains three monitoring components:

HEAD 1 - SYSTEM VITALS
Collects system information such as CPU usage, RAM usage,
processes and threads.

HEAD 2 - NETWORK WATCHDOG
Collects network connection information, including TCP
and UDP connection telemetry.

HEAD 3 - LOCAL AI BRAIN
Uses a local machine-learning behavioural model based on
Isolation Forest to identify unusual system behaviour.

The Central Decision Core validates and evaluates reports
from the monitoring components.

3. V19 AI AGENT ARCHITECTURE

Cerberus AI V19 introduces four specialised agents:

SYSTEM AGENT
Analyses system telemetry and reports system-related risk.

NETWORK AGENT
Analyses available network telemetry.
Its current report may not provide a risk_level.
Do not invent a network risk classification.

BEHAVIOURAL AI AGENT
Interprets behavioural analysis results.
It can report NORMAL or ANOMALY.
An anomaly is not proof of malware.

THREAT INVESTIGATOR
Combines available agent reports and produces an
overall investigation result.

4. CENTRAL AI ORCHESTRATOR

The Central AI Orchestrator coordinates the specialised
agents and collects their reports into a unified result.

The orchestrator has been implemented and its test suite
has passed 9 tests.

A successful orchestrator run means the components executed
successfully. It does NOT mean the computer is malware-free.

5. CURRENT CHATBOT STATUS

The Central Chatbot Engine V1.1 connects to the local
Ollama model llama3.2:3b.

It has built-in knowledge about Cerberus AI's identity,
architecture and development status.

IMPORTANT:
This chatbot is not yet connected to live agent reports.
It must not pretend to know current CPU usage, RAM usage,
network activity, detected anomalies or incident results.

Live Agent Report Integration is a subsequent development
task.

6. PRIVACY AND SECURITY LIMITATIONS

The current monitoring and orchestration architecture
is read-only.

Do not claim that Cerberus AI has blocked a connection,
terminated a process, changed a firewall, quarantined a
file or performed another security action.

Detection, anomaly, investigation and enforcement are
different things.

An anomaly does not automatically mean malware.
A successful analysis does not prove a system is clean.

7. FUTURE ROADMAP

The following are planned development areas, not features
that should automatically be described as completed:

- Central AI Assistant with live agent report integration
- Dashboard and visual security reports
- Intelligent Memory Engine
- Advanced Threat Intelligence
- Advanced AI Cybersecurity Agents
- Privacy and Zero-Knowledge Proof (ZKP) architecture
- Advanced authentication, including FIDO2 and Passkeys
- Security Response System
- Performance and Reliability improvements
- Product development and launch

Never claim a planned feature is already operational.

8. HOW TO EXPLAIN CERBERUS AI

When asked "What is Cerberus AI?", explain:

Cerberus AI is a lightweight, privacy-focused, local-first
desktop cybersecurity platform. It monitors system and
network activity and uses local behavioural AI to identify
unusual patterns. Its V19 architecture introduces four
specialised AI agents coordinated by a Central AI
Orchestrator to produce unified security analysis.

Explain that the central chatbot is being developed to
connect with these reports. Do not claim that this
integration is already complete.
"""

    def __init__(
        self,
        model="llama3.2:3b",
        api_url="http://localhost:11434/api/chat",
        timeout=120
    ):

        self.model = model
        self.api_url = api_url
        self.timeout = timeout

        self.system_prompt = (
            "You are the Central AI Assistant of Cerberus AI V19. "
            "You must understand and accurately explain your own "
            "product using the official product knowledge below.\n\n"

            + self.CERBERUS_PRODUCT_KNOWLEDGE +

            "\n\nSTRICT RESPONSE RULES:\n"
            "1. Use the product knowledge as the source of truth "
            "for questions about Cerberus AI.\n"
            "2. Never invent features, components, test results, "
            "telemetry or development progress.\n"
            "3. Clearly distinguish implemented, in-development "
            "and planned features.\n"
            "4. If asked what Cerberus AI is, explain its actual "
            "purpose and architecture directly.\n"
            "5. Do not give a mythological explanation of the "
            "product name unless specifically asked about the name.\n"
            "6. You do not currently have access to live agent "
            "reports. Say so when asked about live system status.\n"
            "7. An anomaly is not proof of malware.\n"
            "8. Never claim that a security action was performed "
            "without verified evidence.\n"
            "9. The current system is read-only. Never claim to "
            "have modified or protected the user's computer.\n"
            "10. Answer clearly, naturally and without unnecessary "
            "technical complexity."
        )

    # --------------------------------------------------
    # BUILD REQUEST
    # --------------------------------------------------

    def build_payload(self, question):

        return {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": self.system_prompt
                },
                {
                    "role": "user",
                    "content": question
                }
            ],
            "stream": False,
            "options": {
                "temperature": 0.2,
                "num_ctx": 2048,
                "num_predict": 350
            }
        }

    # --------------------------------------------------
    # ASK LOCAL AI
    # --------------------------------------------------

    def ask(self, question):

        if not isinstance(question, str):
            return {
                "status": "INVALID_INPUT",
                "answer": None,
                "error": "Question must be a string."
            }

        question = question.strip()

        if not question:
            return {
                "status": "INVALID_INPUT",
                "answer": None,
                "error": "Question cannot be empty."
            }

        payload = self.build_payload(question)

        request_data = json.dumps(payload).encode("utf-8")

        request = urllib.request.Request(
            self.api_url,
            data=request_data,
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

        try:

            with urllib.request.urlopen(
                request,
                timeout=self.timeout
            ) as response:

                response_data = response.read().decode("utf-8")

            result = json.loads(response_data)

            answer = (
                result.get("message", {}).get("content", "")
            ).strip()

            if not answer:

                return {
                    "status": "FAILED",
                    "answer": None,
                    "error": "Ollama returned an empty response."
                }

            return {
                "status": "SUCCESS",
                "model": self.model,
                "version": self.VERSION,
                "answer": answer,
                "local_processing": True,
                "product_knowledge": True,
                "live_agent_reports_connected": False,
                "security_enforcement": "DISABLED",
                "error": None
            }

        except urllib.error.HTTPError as error:

            return {
                "status": "FAILED",
                "answer": None,
                "error": f"Ollama HTTP error: {error.code}"
            }

        except urllib.error.URLError:

            return {
                "status": "CONNECTION_FAILED",
                "answer": None,
                "error": (
                    "Cannot connect to Ollama. "
                    "Check whether Ollama is running."
                )
            }

        except TimeoutError:

            return {
                "status": "TIMEOUT",
                "answer": None,
                "error": "Ollama request timed out."
            }

        except json.JSONDecodeError:

            return {
                "status": "FAILED",
                "answer": None,
                "error": "Invalid response received from Ollama."
            }

        except Exception as error:

            return {
                "status": "FAILED",
                "answer": None,
                "error": str(error)
            }

    # --------------------------------------------------
    # DISPLAY RESPONSE
    # --------------------------------------------------

    def display_response(self, result):

        print("\n" + "=" * 65)
        print("             CERBERUS AI - LOCAL CHATBOT")
        print("=" * 65)

        print("Status:", result.get("status"))

        if result.get("status") == "SUCCESS":

            print("Version:", result.get("version"))
            print("Model:", result.get("model"))
            print("Local Processing:", result.get("local_processing"))
            print(
                "Live Agent Reports Connected:",
                result.get("live_agent_reports_connected")
            )

            print("\nCerberus AI:")
            print(result.get("answer"))

        else:

            print("Error:", result.get("error"))

        print("=" * 65)


# --------------------------------------------------
# INTERACTIVE CHAT MODE
# --------------------------------------------------

def main():

    chatbot = CentralChatbotEngine()

    print("=" * 65)
    print("          CERBERUS AI - CENTRAL CHATBOT ENGINE")
    print("                       VERSION 1.1")
    print("=" * 65)

    print("Model:", chatbot.model)
    print("Mode: LOCAL")
    print("Product Knowledge: ENABLED")
    print("Live Agent Reports: NOT CONNECTED")
    print("Security Enforcement: DISABLED")
    print("\nType 'exit' to close the chatbot.")

    while True:

        try:

            question = input("\nYou: ").strip()

            if question.lower() in {"exit", "quit"}:
                print("\nCerberus AI chatbot closed.")
                break

            result = chatbot.ask(question)

            chatbot.display_response(result)

        except KeyboardInterrupt:

            print("\n\nChatbot interrupted.")
            break


if __name__ == "__main__":
    main()
