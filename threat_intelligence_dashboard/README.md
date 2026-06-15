# Threat Intelligence Dashboard

This is a Python-based Threat Intelligence Dashboard using Streamlit for the frontend and PostgreSQL for the database.

## Setup

1. Install dependencies: `pip install -r requirements.txt`

2. Start the database: `docker-compose up -d`

3. Run the app: `streamlit run app.py`

## Database

The database is initialized with a table `threat_indicators` containing columns: id, indicator, type, source, risk_score, timestamp.