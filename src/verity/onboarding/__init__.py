"""Onboarding and configuration assessment module."""

from __future__ import annotations

from verity.onboarding.backup import AtomicBackupManager
from verity.onboarding.claude_desktop import (
    ClaudeDesktopPatcher,
    ClaudeDesktopPatchResult,
    default_claude_desktop_config_path,
)
from verity.onboarding.config_scanner import StaticConfigScanner
from verity.onboarding.controller import OnboardingController
from verity.onboarding.doctor import collect_doctor_report, run_doctor
from verity.onboarding.jsonc_patcher import JsoncPatcher
from verity.onboarding.models import (
    ConfigAssessmentReport,
    ConfigSecurityFinding,
    ConnectionAndPolicyProfile,
    McpSurfaceAssessment,
    OnboardingState,
)
from verity.onboarding.vscode_copilot import (
    VsCodeCopilotPatcher,
    VsCodeCopilotPatchResult,
    VsCodePatchFileResult,
)
from verity.onboarding.wizard import run_init

__all__ = [
    "AtomicBackupManager",
    "ClaudeDesktopPatchResult",
    "ClaudeDesktopPatcher",
    "ConfigAssessmentReport",
    "ConfigSecurityFinding",
    "ConnectionAndPolicyProfile",
    "JsoncPatcher",
    "McpSurfaceAssessment",
    "OnboardingController",
    "OnboardingState",
    "StaticConfigScanner",
    "VsCodeCopilotPatchResult",
    "VsCodeCopilotPatcher",
    "VsCodePatchFileResult",
    "collect_doctor_report",
    "default_claude_desktop_config_path",
    "run_doctor",
    "run_init",
]
