import type { FindingPanel, OcsfClassUid } from "../types";
import { AppSecPostureFindingPanel } from "../panels/AppSecPostureFindingPanel";
import { ComplianceFindingPanel } from "../panels/ComplianceFindingPanel";
import { DataSecurityFindingPanel } from "../panels/DataSecurityFindingPanel";
import { DetectionFindingPanel } from "../panels/DetectionFindingPanel";
import { IamAnalysisFindingPanel } from "../panels/IamAnalysisFindingPanel";
import { IncidentFindingPanel } from "../panels/IncidentFindingPanel";
import { VulnerabilityFindingPanel } from "../panels/VulnerabilityFindingPanel";

export const renderers: Readonly<Record<OcsfClassUid, FindingPanel>> = {
  2002: VulnerabilityFindingPanel,
  2003: ComplianceFindingPanel,
  2004: DetectionFindingPanel,
  2005: IncidentFindingPanel,
  2006: DataSecurityFindingPanel,
  2007: AppSecPostureFindingPanel,
  2008: IamAnalysisFindingPanel,
};
