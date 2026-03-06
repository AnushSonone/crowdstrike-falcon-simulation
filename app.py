"""
app.py - Streamlit Chat UI for Falcon Scout

This is the entry point of the application. It creates a web-based chat
interface where users (playing the role of SOC analysts) can interact with
the Falcon Scout AI agent to investigate cybersecurity threats.

This file ties together ALL previous phases:
    - Phase 1 (data.py):       The simulated security data the agent analyzes
    - Phase 2 (tools.py):      The tools the agent calls to investigate threats
    - Phase 3 (agent.py):      The AI agent brain that reasons and decides
    - Phase 4 (guardrails.py): The safety layer that protects inputs and outputs

To run this app:
    streamlit run app.py

The app will open in your browser at http://localhost:8501
"""

import streamlit as st
from dotenv import load_dotenv

# Load the OpenAI API key from the .env file.
# This must happen BEFORE we import the agent, because the agent
# creates an OpenAI client that reads the OPENAI_API_KEY environment variable.
load_dotenv()

from agent import ConversationManager
from guardrails import GuardrailsManager
from data import SECURITY_ALERTS


# =============================================================================
# PAGE CONFIGURATION
#
# Streamlit's set_page_config() must be the first Streamlit command called.
# It sets the browser tab title, icon, and layout.
# =============================================================================

st.set_page_config(
    page_title="Falcon Scout - AI Threat Analyst",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# =============================================================================
# CUSTOM STYLING
#
# Inject custom CSS to give the app a dark, CrowdStrike-inspired look.
# CrowdStrike's brand uses dark backgrounds with red accents.
# =============================================================================

st.markdown("""
<style>
    /* Header styling */
    .main-header {
        font-size: 2rem;
        font-weight: 700;
        color: #e8e8e8;
        margin-bottom: 0.5rem;
    }
    .sub-header {
        font-size: 1rem;
        color: #a0a0a0;
        margin-bottom: 1.5rem;
    }

    /* Alert cards in the sidebar */
    .alert-card {
        padding: 0.75rem;
        border-radius: 0.5rem;
        margin-bottom: 0.5rem;
        border-left: 4px solid;
    }
    .alert-critical {
        border-left-color: #ff4444;
        background-color: rgba(255, 68, 68, 0.1);
    }
    .alert-high {
        border-left-color: #ff8800;
        background-color: rgba(255, 136, 0, 0.1);
    }
    .alert-medium {
        border-left-color: #ffcc00;
        background-color: rgba(255, 204, 0, 0.1);
    }
    .alert-low {
        border-left-color: #44bb44;
        background-color: rgba(68, 187, 68, 0.1);
    }

    /* Tool usage display */
    .tool-badge {
        display: inline-block;
        padding: 0.2rem 0.6rem;
        border-radius: 1rem;
        font-size: 0.75rem;
        margin: 0.2rem;
        background-color: rgba(100, 100, 255, 0.2);
        color: #8888ff;
    }

    /* Guardrail status */
    .guardrail-pass {
        color: #44bb44;
    }
    .guardrail-fail {
        color: #ff4444;
    }
</style>
""", unsafe_allow_html=True)


# =============================================================================
# SESSION STATE INITIALIZATION
#
# Streamlit reruns the entire script on every user interaction (button click,
# text input, etc.). Session state persists data across these reruns.
#
# We store:
#   - The ConversationManager (agent + chat history)
#   - The GuardrailsManager (safety checks)
#   - Message display history (what's shown in the chat UI)
#   - Tool call history (what tools were used per message)
# =============================================================================

# Initialize the conversation manager (the agent) once per session.
# "if X not in st.session_state" ensures we only create it on the first run,
# not on every rerun. Without this, the agent and its memory would be
# recreated every time the user sends a message.
if "conversation" not in st.session_state:
    st.session_state.conversation = ConversationManager()

if "guardrails" not in st.session_state:
    st.session_state.guardrails = GuardrailsManager()

# Message history for the chat display.
# Each entry is a dict with "role" (user/assistant) and "content".
# This is separate from the agent's internal memory -- this is just
# for displaying messages in the Streamlit chat UI.
if "messages" not in st.session_state:
    st.session_state.messages = []

# Tool call history -- tracks which tools were used for each assistant message.
# Keyed by message index so we can display tools alongside each response.
if "tool_calls" not in st.session_state:
    st.session_state.tool_calls = {}


# =============================================================================
# SIDEBAR
#
# The sidebar contains:
#   1. App title and description
#   2. Alert queue -- clickable alerts from our simulated data
#   3. Quick action buttons for common investigations
#   4. Session controls (clear history)
#   5. Guardrail status
# =============================================================================

with st.sidebar:
    # --- App Branding ---
    st.markdown("# 🛡️ Falcon Scout")
    st.markdown(
        "*AI-Powered Threat Analyst*  \n"
        "Inspired by CrowdStrike's Charlotte AI"
    )
    st.divider()

    # --- Alert Queue ---
    # Display all alerts from our simulated data as clickable cards.
    # When an analyst clicks an alert, it automatically populates the
    # chat with an investigation request for that alert.
    st.markdown("### 📋 Alert Queue")
    st.caption("Click an alert to investigate it")

    for alert in SECURITY_ALERTS:
        # Color-code alerts by severity
        severity_class = f"alert-{alert.severity.value}"
        severity_emoji = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🟢",
        }.get(alert.severity.value, "⚪")

        # Create a button for each alert. When clicked, it sends
        # an investigation request to the agent.
        col1, col2 = st.columns([0.85, 0.15])
        with col1:
            st.markdown(
                f"**{severity_emoji} {alert.alert_id}** | {alert.severity.value.upper()}  \n"
                f"<small>{alert.title[:60]}...</small>",
                unsafe_allow_html=True,
            )
        with col2:
            if st.button("🔍", key=f"btn_{alert.alert_id}", help=f"Investigate {alert.alert_id}"):
                # Set a flag that will trigger the investigation in the main chat area
                st.session_state.pending_query = (
                    f"Investigate alert {alert.alert_id}. Classify the threat, "
                    f"look up any indicators, query the threat graph for connected "
                    f"entities, and recommend a response."
                )

    st.divider()

    # --- Quick Actions ---
    # Pre-built queries for common investigation tasks.
    # These save analysts from typing repetitive queries.
    st.markdown("### ⚡ Quick Actions")

    if st.button("📊 Show All Critical Alerts", use_container_width=True):
        st.session_state.pending_query = (
            "List all critical severity alerts in the system and give me a brief "
            "summary of each one. Which should I prioritize first?"
        )

    if st.button("🕸️ Map Attack Chains", use_container_width=True):
        st.session_state.pending_query = (
            "Using the threat graph, map out the full attack chain across all "
            "endpoints. Show me how the attacks are connected and which endpoints "
            "are compromised."
        )

    if st.button("👤 Threat Actor Summary", use_container_width=True):
        st.session_state.pending_query = (
            "What threat actors are active in our environment? Look up any "
            "indicators associated with them and summarize their tactics."
        )

    st.divider()

    # --- Session Controls ---
    st.markdown("### ⚙️ Session")

    if st.button("🗑️ Clear Conversation", use_container_width=True):
        # Reset everything -- agent memory, display messages, tool history
        st.session_state.conversation.clear_history()
        st.session_state.messages = []
        st.session_state.tool_calls = {}
        st.rerun()

    # Show guardrail status
    st.divider()
    st.markdown("### 🔒 Guardrails Status")
    st.markdown("✅ Prompt Injection Detection: **Active**")
    st.markdown("✅ PII Redaction: **Active**")
    rate_info = st.session_state.guardrails.rate_limiter
    used = len([
        ts for ts in rate_info.requests
        if __import__("time").time() - ts < rate_info.window_seconds
    ])
    st.markdown(f"✅ Rate Limiting: **{used}/{rate_info.max_requests}** requests")
    st.markdown("✅ Audit Logging: **Active**")


# =============================================================================
# MAIN CHAT AREA
#
# The main content area contains:
#   1. Header with app title
#   2. Chat message history (scrollable)
#   3. Chat input box at the bottom
#
# Streamlit's chat components (st.chat_message, st.chat_input) provide
# a modern chat UI out of the box -- message bubbles, user/assistant
# avatars, and auto-scrolling.
# =============================================================================

# --- Header ---
st.markdown('<div class="main-header">🛡️ Falcon Scout</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-header">AI-Powered Cybersecurity Threat Analyst | '
    'Investigate alerts, trace attack chains, and get response recommendations</div>',
    unsafe_allow_html=True,
)

# --- Display Chat History ---
# Loop through all stored messages and render them in the chat UI.
# Each message is displayed as a chat bubble with the appropriate avatar.
for idx, message in enumerate(st.session_state.messages):
    with st.chat_message(message["role"], avatar="🧑‍💻" if message["role"] == "user" else "🛡️"):
        st.markdown(message["content"])

        # If this is an assistant message and we have tool call data for it,
        # display which tools the agent used. This makes the agent's
        # reasoning transparent -- the analyst can see what the agent did
        # behind the scenes to arrive at its answer.
        if message["role"] == "assistant" and idx in st.session_state.tool_calls:
            tools_used = st.session_state.tool_calls[idx]
            if tools_used:
                with st.expander(f"🔧 Tools Used ({len(tools_used)})", expanded=False):
                    for tc in tools_used:
                        st.markdown(f"**{tc['tool']}**")
                        st.code(f"Input: {tc['input']}", language="json")
                        if tc.get("output_preview"):
                            st.caption(f"Output preview: {tc['output_preview'][:150]}...")


# =============================================================================
# CHAT INPUT PROCESSING
#
# This section handles two types of input:
#   1. Pending queries from sidebar buttons (stored in session_state)
#   2. Direct user input from the chat box
#
# Both go through the same pipeline:
#   Input -> Guardrails check -> Agent processing -> Output guardrails -> Display
# =============================================================================

# Check if there's a pending query from a sidebar button click
user_input = None
if "pending_query" in st.session_state:
    user_input = st.session_state.pending_query
    del st.session_state.pending_query

# Chat input box -- this is the text field at the bottom of the chat
chat_input = st.chat_input("Ask about security alerts, threats, or indicators...")

# Use whichever input is available (sidebar button takes priority)
if chat_input and not user_input:
    user_input = chat_input

# Process the input if we have one
if user_input:
    # --- Display the user's message in the chat ---
    with st.chat_message("user", avatar="🧑‍💻"):
        st.markdown(user_input)
    st.session_state.messages.append({"role": "user", "content": user_input})

    # --- Run input through guardrails (Phase 4) ---
    # This checks for prompt injection and rate limits BEFORE
    # the query reaches the agent.
    input_check = st.session_state.guardrails.process_input(user_input)

    if not input_check["allowed"]:
        # --- BLOCKED: Guardrails caught something ---
        # Display the block reason as the assistant's response.
        # The query never reaches the agent.
        block_message = f"⚠️ **Request Blocked**\n\n{input_check['block_reason']}"
        with st.chat_message("assistant", avatar="🛡️"):
            st.markdown(block_message)
        st.session_state.messages.append({"role": "assistant", "content": block_message})

        # Log the blocked interaction
        st.session_state.guardrails.process_output(
            user_input=user_input,
            agent_response="",
            injection_check=input_check["injection_check"],
            rate_limit=input_check["rate_limit"],
            tool_calls=[],
            blocked=True,
            block_reason=input_check["block_reason"],
        )
    else:
        # --- ALLOWED: Send to the agent ---
        with st.chat_message("assistant", avatar="🛡️"):
            # Show a spinner while the agent is thinking.
            # The agent may call multiple tools, which takes time.
            with st.spinner("🔍 Analyzing threat data..."):
                try:
                    # Send the query to the agent (Phase 3).
                    # The agent will reason, call tools, and return a response.
                    result = st.session_state.conversation.chat(user_input)

                    agent_response = result["response"]
                    tool_calls = result.get("tool_calls", [])

                    # Run the output through guardrails (Phase 4).
                    # This redacts PII and logs the interaction.
                    clean_response = st.session_state.guardrails.process_output(
                        user_input=user_input,
                        agent_response=agent_response,
                        injection_check=input_check["injection_check"],
                        rate_limit=input_check["rate_limit"],
                        tool_calls=tool_calls,
                    )

                    # Display the agent's response
                    st.markdown(clean_response)

                    # Display which tools the agent used (transparency)
                    if tool_calls:
                        with st.expander(f"🔧 Tools Used ({len(tool_calls)})", expanded=False):
                            for tc in tool_calls:
                                st.markdown(f"**{tc['tool']}**")
                                st.code(f"Input: {tc['input']}", language="json")
                                if tc.get("output_preview"):
                                    st.caption(f"Output preview: {tc['output_preview'][:150]}...")

                    # Store the message and tool calls for display on rerun
                    msg_idx = len(st.session_state.messages)
                    st.session_state.messages.append({"role": "assistant", "content": clean_response})
                    if tool_calls:
                        st.session_state.tool_calls[msg_idx] = tool_calls

                except Exception as e:
                    # Handle any errors gracefully -- show the error in the chat
                    # rather than crashing the entire app.
                    error_msg = f"❌ **Error:** {str(e)}\n\nPlease check that your OpenAI API key is set correctly in the `.env` file."
                    st.markdown(error_msg)
                    st.session_state.messages.append({"role": "assistant", "content": error_msg})
