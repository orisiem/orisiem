"""Registro de modelos originais de playbook e runbook por categoria."""

from . import playbooks, runbooks


def playbook_template(category):
    return playbooks.TEMPLATES.get(category) or playbooks.TEMPLATES["generic"]


def runbook_template(category):
    return runbooks.TEMPLATES.get(category) or runbooks.TEMPLATES["generic"]