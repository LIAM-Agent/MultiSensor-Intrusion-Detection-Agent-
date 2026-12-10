from html import escape
from pathlib import Path

import streamlit as st


def apply_style():
    css = Path(__file__).resolve().parents[1] / "assets/sentinel.css"
    st.html(css.read_text(encoding="utf-8"))


def heading(title, subtitle):
    st.html(f'<div class="sentinel-header"><h1>{escape(title)}</h1><p>{escape(subtitle)}</p></div>')


def format_count(value):
    return "—" if value is None else f"{value:,}".replace(",", " ")


def format_percent(value):
    return "—" if value is None else f"{value:.2f}".replace(".", ",") + " %"
