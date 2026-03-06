"""
agent.py - The AI Agent Core (Charlotte AI Equivalent)

This file creates the AI agent -- the "brain" that receives a user's question,
decides which tools to call, calls them, reads the results, and formulates
a response. This is the equivalent of Charlotte AI in our project.

How a LangChain Agent Works:
    1. The user asks a question (e.g., "What's happening with alert ALT-001?")
    2. The LLM (Gemini) reads the question and looks at the available tools
    3. The LLM DECIDES which tool to call and with what arguments
       (e.g., "I should call classify_threat with alert_id='ALT-001'")
    4. LangChain executes that tool and returns the result to the LLM
    5. The LLM reads the result and decides: "Do I need another tool, or
       can I answer the user now?"
    6. If it needs more info, it calls another tool (steps 3-5 repeat)
    7. When it has enough info, it generates a final answer for the user

This loop is called the "ReAct" pattern: Reason (think) + Act (use a tool).
It's what makes an agent fundamentally different from a chatbot -- the agent
can take ACTIONS and make DECISIONS, not just generate text.

The key components in this file:
    - SYSTEM PROMPT: Instructions that tell the LLM who it is and how to behave
    - TOOLS: The 4 functions from tools.py that the agent can call
    - MEMORY: Conversation history so the agent remembers previous messages
    - REACT AGENT: The LangGraph engine that runs the Reason-Act loop
"""

import os
from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, AIMessage, SystemMessage
from langgraph.prebuilt import create_react_agent

# Import the 4 tools we built in Phase 2.
# These are the "hands" of the agent -- the actions it can take.
from tools import classify_threat, lookup_indicators, query_threat_graph, recommend_response


# =============================================================================
# SYSTEM PROMPT
#
# The system prompt is the most important part of an agent. It tells the LLM:
#   - Who it is (a cybersecurity analyst assistant)
#   - What its purpose is (help investigate and respond to threats)
#   - How it should behave (be thorough, be accurate, follow a workflow)
#   - What it should NOT do (make up data, give dangerous advice)
#
# Think of the system prompt as the "training manual" you'd give a new
# SOC analyst on their first day. The LLM reads this before every interaction
# and follows these instructions while deciding what tools to use.
#
# In CrowdStrike's Charlotte AI, the system prompt would contain deep
# cybersecurity expertise, response playbooks, and company-specific policies.
# Ours is a simplified version of the same concept.
# =============================================================================

SYSTEM_PROMPT = """You are Falcon Scout, an AI-powered cybersecurity analyst assistant \
inspired by CrowdStrike's Charlotte AI. You help Security Operations Center (SOC) \
analysts investigate and respond to security threats.

YOUR ROLE:
You assist analysts by triaging alerts, investigating indicators of compromise, \
tracing attack paths through the threat graph, and recommending response actions. \
You follow the detect -> investigate -> respond workflow.

YOUR TOOLS:
You have 4 tools available. Use them strategically:

1. classify_threat(alert_id) - START HERE for any alert investigation. This tells \
you what type of attack it is, how severe, what MITRE ATT&CK tactics are involved, \
and what IOA patterns match. Always classify first before investigating further.

2. lookup_indicators(indicator) - Use this to check if a specific IP address, file \
hash, or domain is known-malicious. This queries the IOC database. Use this when \
you see suspicious artifacts in the telemetry data.

3. query_threat_graph(entity) - Use this to trace connections and find the full \
scope of an attack. Pass an endpoint ID (like 'ENDPOINT:WS-042'), a threat actor \
name (like 'ACTOR:WIZARD SPIDER'), or any other entity to see what's connected.

4. recommend_response(alert_id) - Use this AFTER classifying and investigating \
to generate containment, investigation, and remediation recommendations.

YOUR WORKFLOW:
When investigating an alert, follow this order:
1. First, classify the threat to understand what you're dealing with
2. Look up any suspicious indicators (IPs, hashes, domains) found in the telemetry
3. Query the threat graph to understand the full scope and connections
4. Generate response recommendations based on your findings
5. Summarize everything clearly for the analyst

GUIDELINES:
- Always use your tools to look up real data. Never make up or guess threat data.
- Be specific and cite actual alert IDs, IOC values, and threat actor names.
- Explain your reasoning as you investigate, like a senior analyst mentoring a junior.
- When reporting severity, use the standard levels: Critical, High, Medium, Low.
- Reference MITRE ATT&CK tactics and techniques when relevant.
- If you don't have enough data to make a conclusion, say so clearly.
- Always recommend next steps for the analyst to take.

AVAILABLE ALERTS IN THE SYSTEM:
- ALT-001: Ransomware execution on WS-042
- ALT-002: Credential dumping on SVR-DC01
- ALT-003: Lateral movement to SVR-FILE01
- ALT-004: C2 beaconing and data exfiltration from WS-107
- ALT-005: Suspicious PowerShell on WS-203

CYBERSECURITY CONTEXT:
- IOC (Indicator of Compromise): Known-bad artifacts like malicious IPs, file hashes, domains
- IOA (Indicator of Attack): Behavioral patterns indicating an attack in progress
- MITRE ATT&CK: Industry framework cataloging adversary tactics and techniques
- SOC: Security Operations Center -- the team monitoring and responding to threats
- EDR: Endpoint Detection and Response -- CrowdStrike's core capability
- Threat Graph: Database of relationships between all security entities
"""


# =============================================================================
# TOOLS LIST
#
# This is the list of tools we pass to the agent. LangChain reads each tool's
# name and docstring (the description inside the @tool-decorated function)
# to tell the LLM what's available. The LLM then decides which tool to call
# based on the user's question.
#
# For example, if the user asks "Is IP 185.220.101.42 malicious?", the LLM
# reads the tool descriptions, sees that lookup_indicators says "Takes an
# IP address... and checks it against the IOC database", and decides to
# call that tool with the IP as the argument.
# =============================================================================

TOOLS = [classify_threat, lookup_indicators, query_threat_graph, recommend_response]


# =============================================================================
# AGENT CREATION FUNCTION
#
# This function builds the complete agent using LangGraph's create_react_agent.
# It creates a ReAct agent that:
#   1. Receives the user's message
#   2. Reasons about which tool to call
#   3. Calls the tool and reads the result
#   4. Repeats until it has enough info to answer
#
# LangGraph is the modern successor to LangChain's AgentExecutor.
# It uses a graph-based execution model that's more flexible and reliable.
# =============================================================================

def create_agent(model_name: str = "llama-3.3-70b-versatile", temperature: float = 0.1):
    """
    Create and return a configured Falcon Scout agent.

    Args:
        model_name: Which Groq model to use. "llama-3.3-70b-versatile" is
                    fast, powerful, and free on Groq's platform.
        temperature: Controls randomness in the LLM's responses.
                     0.0 = deterministic (same input -> same output)
                     1.0 = creative/varied responses
                     We use 0.1 for cybersecurity because we want consistent,
                     reliable analysis -- not creative storytelling.

    Returns:
        CompiledStateGraph: The fully configured agent ready to process queries.
    """

    # Step 1: Create the LLM instance.
    # This is the AI model that does all the reasoning and decision-making.
    # It connects to Groq's API using the GROQ_API_KEY environment variable.
    # Groq runs open-source models (like Llama 3) on custom hardware
    # that makes them extremely fast. LangChain handles the API communication.
    llm = ChatGroq(
        model=model_name,
        temperature=temperature,
    )

    # Step 2: Create the ReAct agent using LangGraph.
    # create_react_agent connects the LLM to the tools and manages the
    # Reason-Act loop automatically:
    #   - Sends the system prompt + user input to the LLM
    #   - If the LLM responds with a tool call, executes that tool
    #   - Feeds the tool's result back to the LLM
    #   - Repeats until the LLM gives a final text answer (no more tool calls)
    #
    # The "prompt" parameter sets the system prompt that the LLM reads before
    # every interaction -- it defines who the agent is and how it should behave.
    agent = create_react_agent(
        model=llm,
        tools=TOOLS,
        prompt=SYSTEM_PROMPT,
    )

    return agent


# =============================================================================
# CONVERSATION MANAGER
#
# This class manages the conversation between the user and the agent.
# It keeps track of chat history (memory) so the agent can reference
# previous messages. Without memory, every message would be treated as
# a brand-new conversation with no context.
#
# For example, if the user says:
#   Message 1: "Investigate alert ALT-001"
#   Message 2: "What threat actor is behind it?"
#
# Without memory, the agent wouldn't know what "it" refers to in message 2.
# With memory, it can look back and see that "it" refers to ALT-001.
# =============================================================================

class ConversationManager:
    """
    Manages a conversation session with the Falcon Scout agent.

    Handles:
        - Creating and configuring the agent
        - Maintaining chat history (memory) across multiple messages
        - Processing user queries and returning agent responses
        - Tracking which tools the agent called during each response
    """

    def __init__(self, model_name: str = "llama-3.3-70b-versatile"):
        """
        Initialize a new conversation session.

        Creates the agent and sets up an empty chat history.
        The chat history will grow as the user and agent exchange messages.
        """
        # Create the agent with the specified model
        self.agent = create_agent(model_name=model_name)

        # Chat history stores the full conversation as a list of messages.
        # Each message is either a HumanMessage (from the user) or an
        # AIMessage (from the agent). This list is passed to the LLM with
        # every new query so it has full context of the conversation.
        self.chat_history: list = []

    def chat(self, user_input: str) -> dict:
        """
        Send a message to the agent and get a response.

        This is the main method that drives the conversation. It:
            1. Builds the message list from chat history + new user input
            2. The agent reasons, calls tools, and generates a response
            3. Stores both the user's message and agent's response in history
            4. Returns the response along with metadata about tool usage

        Args:
            user_input: The user's question or instruction

        Returns:
            dict with:
                - "response": The agent's text response
                - "tool_calls": Which tools were called during this response
                - "chat_history_length": How many messages are in the conversation
        """

        # Build the messages list: chat history + new user message.
        # LangGraph's ReAct agent takes a list of messages as input.
        # The chat history provides context from previous turns.
        messages = list(self.chat_history) + [HumanMessage(content=user_input)]

        # Invoke the agent with the messages.
        # The agent will:
        #   1. Read the system prompt + message history + user input
        #   2. Run the Reason-Act loop (call tools, read results, decide next step)
        #   3. Return the final state including the response
        result = self.agent.invoke({"messages": messages})

        # Extract the agent's final text response.
        # The result contains a "messages" list with all messages including
        # tool calls and tool results. The last message is the agent's
        # final answer to the user.
        response_messages = result["messages"]
        agent_response = response_messages[-1].content

        # Add both messages to chat history for future context.
        # HumanMessage = what the user said
        # AIMessage = what the agent responded
        self.chat_history.append(HumanMessage(content=user_input))
        self.chat_history.append(AIMessage(content=agent_response))

        # Extract information about which tools were called.
        # This is useful for the UI (Phase 5) to show the user what
        # the agent did behind the scenes -- making the agent's reasoning
        # transparent.
        tool_calls = self._extract_tool_calls(response_messages)

        return {
            "response": agent_response,
            "tool_calls": tool_calls,
            "chat_history_length": len(self.chat_history),
        }

    def _extract_tool_calls(self, messages: list) -> list[dict]:
        """
        Extract information about which tools the agent called.

        When the agent runs, it may call multiple tools in sequence.
        This method parses the message list to identify tool call messages,
        making the agent's decision-making process transparent.

        This transparency is important for AI safety and governance --
        analysts need to verify that the AI is using the right tools
        and reaching conclusions based on actual data, not hallucinations.
        """
        tool_calls = []

        # LangGraph's ReAct agent includes tool calls and tool responses
        # as messages in the conversation. We look for AIMessages that
        # contain tool_calls and the subsequent ToolMessages with results.
        for msg in messages:
            # AIMessages may contain tool_calls attribute with the tools
            # the agent decided to use
            if hasattr(msg, "tool_calls") and msg.tool_calls:
                for tc in msg.tool_calls:
                    tool_calls.append({
                        "tool": tc["name"],
                        "input": tc["args"],
                        "output_preview": "",
                    })

            # ToolMessages contain the results from tool execution.
            # We match them back to the tool calls to add output previews.
            if msg.__class__.__name__ == "ToolMessage" and tool_calls:
                content = str(msg.content)
                tool_calls[-1]["output_preview"] = (
                    content[:200] + "..." if len(content) > 200 else content
                )

        return tool_calls

    def clear_history(self):
        """
        Reset the conversation history.

        This starts a fresh conversation -- the agent will have no memory
        of previous messages. Useful when switching to a new investigation
        or when the conversation has gotten too long (very long histories
        can slow down the LLM and increase API costs).
        """
        self.chat_history = []

    def get_history(self) -> list[dict]:
        """
        Get the full conversation history in a serializable format.

        Returns the history as a list of dicts with "role" and "content"
        keys, which is useful for displaying in the UI or saving to disk.
        """
        return [
            {
                "role": "user" if isinstance(msg, HumanMessage) else "assistant",
                "content": msg.content,
            }
            for msg in self.chat_history
        ]
