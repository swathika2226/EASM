from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ImpactLevel = Literal["Critical", "High", "Medium", "Low"]


class BusinessImpactSimulateRequest(BaseModel):
    """Input scenario for qualitative & illustrative business impact simulation."""

    business_id: str = Field(..., min_length=1)
    scenario_name: str = Field(
        default="Remediation & Criticality Scenario",
        min_length=2,
        max_length=160,
    )
    remediated_finding_ids: list[str] = Field(default_factory=list)
    asset_id: str | None = None
    asset_criticality_override: Literal["Critical", "High", "Medium", "Low"] | None = (
        None
    )
    downtime_sensitivity_override: Literal["Low", "Medium", "High", "Critical"] | None = (
        None
    )
    affected_service_focus: str | None = Field(default=None, max_length=160)
    estimated_daily_revenue: float | None = Field(default=None, ge=0)
    employee_count: int | None = Field(default=None, ge=1)
    customer_count: int | None = Field(default=None, ge=0)
    critical_business_services: list[str] | None = None
    downtime_tolerance_hours: float | None = Field(default=None, ge=0)


class ImpactScenarioLevel(BaseModel):
    """Low / Moderate / High impact scenario projection with transparent assumptions."""

    scenario_level: Literal["Low Impact Scenario", "Moderate Impact Scenario", "High Impact Scenario"]
    estimated_downtime_hours: str
    illustrative_financial_exposure: str
    operational_impact: str
    customer_impact: str
    reputation_impact: str
    regulatory_considerations: str
    recommended_preventive_action: str


class ImpactDimensions(BaseModel):
    """Structured qualitative business impact breakdown."""

    operational_impact: ImpactLevel
    service_disruption_risk: ImpactLevel
    data_exposure_risk: ImpactLevel
    reputational_risk: ImpactLevel
    compliance_governance_risk: ImpactLevel


class FindingImpactSummary(BaseModel):
    """Finding-level business impact explanation grounded in database evidence."""

    finding_id: str
    finding_title: str
    severity: str
    asset_id: str
    asset_name: str
    asset_importance: str
    validation_status: str
    impact_score: int
    impact_level: ImpactLevel
    affected_business_services: list[str]
    plain_language_impact: str
    business_consequences: list[str] = Field(default_factory=list)
    contributing_factors: list[str]
    scenario_levels: list[ImpactScenarioLevel] = Field(default_factory=list)


class BusinessImpactOverviewResponse(BaseModel):
    """Baseline real-data business impact overview for a business."""

    business_id: str
    business_name: str
    industry: str
    downtime_sensitivity: str
    customer_data_sensitivity: str
    compliance_obligations: list[str] = Field(default_factory=list)
    important_services: list[str] = Field(default_factory=list)
    estimated_daily_revenue: float | None = None
    employee_count: int | None = None
    customer_count: int | None = None
    downtime_tolerance_hours: float | None = None
    active_findings_count: int
    shadow_assets_count: int
    overall_impact_score: int
    overall_impact_level: ImpactLevel
    dimensions: ImpactDimensions
    key_risk_drivers: list[str]
    plain_language_summary: str
    scenario_levels: list[ImpactScenarioLevel] = Field(default_factory=list)
    methodology_and_assumptions: list[str] = Field(default_factory=list)
    illustrative_disclaimer: str = (
        "Illustrative estimates only — not guaranteed or actual financial losses. "
        "Figures are modeled from user-supplied business inputs and open findings."
    )
    top_finding_impacts: list[FindingImpactSummary]
    data_availability_note: str = ""
    calculated_at: datetime


class BusinessImpactSimulationResponse(BaseModel):
    """Saved simulation comparing baseline vs simulated post-mitigation posture."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    scenario_name: str
    created_by: str
    created_at: datetime
    baseline_score: int
    baseline_level: ImpactLevel
    simulated_score: int
    simulated_level: ImpactLevel
    risk_reduction_points: int
    remediated_findings_count: int
    remaining_active_findings_count: int
    baseline_dimensions: ImpactDimensions
    simulated_dimensions: ImpactDimensions
    services_protected: list[str]
    simulation_notes: str
    scenario_levels: list[ImpactScenarioLevel] = Field(default_factory=list)
    methodology_and_assumptions: list[str] = Field(default_factory=list)
    illustrative_disclaimer: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)
