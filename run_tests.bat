@echo off
REM install pytest into the active venv then run all tests
pip install pytest --quiet
pytest

