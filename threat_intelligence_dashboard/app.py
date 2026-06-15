import streamlit as st
import psycopg2
import pandas as pd
import plotly.express as px
from datetime import date

# 1. PAGE SETUP
st.set_page_config(page_title="SOC Threat Dashboard", layout="wide")

def get_connection():
    return psycopg2.connect(
        host="localhost",
        database="threat_intelligence",
        user="user",
        password="password"
    )

def color_risk(val):
    try:
        score = float(val)
    except:
        return ""
    if score >= 90: return "background-color: #ff4d4d; color: white"
    elif score >= 70: return "background-color: #ff9500; color: white"
    elif score >= 40: return "background-color: #ffd24d; color: black"
    else: return "background-color: #8bd18c; color: black"

# 2. SOC CUSTOM STYLING
st.markdown("""
    <style>
    .main { background-color: #0e1117; }
    [data-testid="stMetric"] {
        background-color: #1e2130;
        padding: 20px;
        border-radius: 12px;
        border-left: 6px solid #ff4b4b;
        box-shadow: 2px 2px 10px rgba(0,0,0,0.5);
    }
    .soc-title {
        color: #ff4b4b;
        font-family: 'Courier New', monospace;
        font-weight: bold;
        font-size: 40px;
        text-shadow: 0px 0px 10px rgba(255, 75, 75, 0.4);
    }
    </style>
    """, unsafe_allow_html=True)

st.markdown('<p class="soc-title">🛡️ THREAT INTELLIGENCE OPS CENTER</p>', unsafe_allow_html=True)
st.caption("Real-time Cyber Threat Ingestion & Heuristic Analysis")
st.markdown("---")

# 3. DATA FETCHING
try:
    conn = get_connection()
    df = pd.read_sql("SELECT * FROM threat_indicators ORDER BY timestamp DESC", conn)
    conn.close()
except Exception as e:
    st.error(f"Database Connection Failed: {e}")
    st.stop()

# 4. SIDEBAR - ALL FILTERS (Requirement 3)
st.sidebar.header("Investigation Control")
search_query = st.sidebar.text_input("🔍 Search Indicator (IP/URL)")
filter_source = st.sidebar.multiselect("Filter by Source", options=df['source'].unique(), default=df['source'].unique())

st.sidebar.markdown("---")
st.sidebar.subheader("Detection Filtering")
filter_mode = st.sidebar.radio("Show Indicators:", ["All", "IP Addresses Only", "URLs Only"])

risk_min, risk_max = st.sidebar.slider("Risk Score Range:", 0, 100, (0, 100))

# --- APPLYING FILTER LOGIC ---
df_filtered = df.copy()
if search_query:
    df_filtered = df_filtered[df_filtered['indicator'].str.contains(search_query, case=False)]
if filter_source:
    df_filtered = df_filtered[df_filtered['source'].isin(filter_source)]

if filter_mode == "IP Addresses Only":
    df_filtered = df_filtered[df_filtered['indicator'].str.contains(r'^\d{1,3}\.', regex=True)]
elif filter_mode == "URLs Only":
    df_filtered = df_filtered[~df_filtered['indicator'].str.contains(r'^\d{1,3}\.', regex=True)]

df_filtered = df_filtered[(df_filtered['risk_score'] >= risk_min) & (df_filtered['risk_score'] <= risk_max)]

# 5. SIDEBAR - THREAT INVESTIGATOR (Requirement 2)
st.sidebar.markdown("---")
st.sidebar.subheader("🎯 Threat Investigator")
options = ["None"] + list(df_filtered['indicator'].unique()[:5]) if not df_filtered.empty else ["None"]
target = st.sidebar.selectbox("Select Indicator to Triage", options)

if target != "None":
    info = df_filtered[df_filtered['indicator'] == target].iloc[0]
    st.sidebar.warning(f"**Target:** {target}\n\n**Risk:** {info['risk_score']}\n\n**Verdict:** {info['type']}")

# 6. TOP LEVEL METRICS
m_col1, m_col2, m_col3 = st.columns(3)
m_col1.metric("Total Indicators", len(df_filtered))
m_col2.metric("🔥 Critical Threats", len(df_filtered[df_filtered['risk_score'] == 100]))
m_col3.metric("Current View Size", len(df_filtered))

# 7. ANALYTICS & FEED (Requirement 1)
tab_analytics, tab_feed = st.tabs(["📊 Operational Intelligence", "🔍 Technical Threat Feed"])

with tab_analytics:
    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("Classification Analytics")
        type_counts = df_filtered['type'].value_counts().reset_index()
        type_counts.columns = ['Category', 'Count']
        fig_donut = px.pie(type_counts, names='Category', values='Count', hole=0.5, template="plotly_dark", color_discrete_sequence=px.colors.sequential.Reds_r)
        fig_donut.update_layout(margin=dict(l=10, r=10, t=10, b=10), height=300)
        st.plotly_chart(fig_donut, use_container_width=True)

    with col_right:
        st.subheader("Source Volume")
        source_counts = df_filtered['source'].value_counts().reset_index()
        source_counts.columns = ['Source', 'Count']
        fig_bar = px.bar(source_counts, x='Count', y='Source', orientation='h', color='Count', color_continuous_scale='Blues', template="plotly_dark")
        fig_bar.update_layout(margin=dict(l=10, r=10, t=10, b=10), height=300, showlegend=False)
        st.plotly_chart(fig_bar, use_container_width=True)

with tab_feed:
    st.subheader("Recent Intelligence Feed")
    st.dataframe(
        df_filtered.head(100).style.applymap(color_risk, subset=['risk_score']),
        use_container_width=True, height=500
    )

# 8. DOWNLOAD FEATURE
st.sidebar.markdown("---")
csv = df_filtered.to_csv(index=False).encode('utf-8')
st.sidebar.download_button(label="📥 Download Threat Report", data=csv, file_name=f"threat_report_{date.today()}.csv", mime='text/csv')