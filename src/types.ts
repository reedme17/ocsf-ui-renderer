// ---------------------------------------------------------------------------
// Shared TypeScript contract for the OCSF UI Renderer app.
//
// The OCSF Findings category (category_uid 2, https://schema.ocsf.io/1.10.0/
// categories/findings) has 7 active classes. They share a large common core of
// attributes and then each adds its own class-specific payload. The types here
// model the common core precisely and leave the class-specific payload open via
// an index signature, so a panel can read `finding.vulnerabilities` (2002) or
// `finding.data_security` (2006) without fighting the compiler.
//
// Rule of thumb for panel authors: read a class-specific attribute through
// getByPath() from "@/ocsf/paths" rather than through a typed property. The
// path string is the thing the UI must display anyway, so reading through the
// path guarantees the annotation and the value can never desync.
// ---------------------------------------------------------------------------

import type * as React from "react";

/** Any JSON value that can appear inside an OCSF document. */
export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

/** A generic OCSF object (a nested `{ ... }` in the finding document). */
export interface OcsfObject {
  [key: string]: unknown;
}

// ---- Common OCSF objects ---------------------------------------------------

/** OCSF `product` object (metadata.product). */
export interface OcsfProduct extends OcsfObject {
  name?: string;
  vendor_name?: string;
  uid?: string;
  version?: string;
  feature?: OcsfObject;
}

/** OCSF `metadata` object — present on every OCSF event. */
export interface OcsfMetadata extends OcsfObject {
  product?: OcsfProduct;
  version?: string;
  uid?: string;
  profiles?: string[];
  correlation_uid?: string;
  extensions?: OcsfObject[];
}

/** OCSF `account` object. */
export interface OcsfAccount extends OcsfObject {
  uid?: string;
  name?: string;
  type?: string;
  type_id?: number;
}

/** OCSF `cloud` object. */
export interface OcsfCloud extends OcsfObject {
  account?: OcsfAccount;
  provider?: string;
  region?: string;
  zone?: string;
  project_uid?: string;
}

/** OCSF `analytic` object (finding_info.analytic). */
export interface OcsfAnalytic extends OcsfObject {
  name?: string;
  uid?: string;
  category?: string;
  type?: string;
  type_id?: number;
  desc?: string;
}

/**
 * OCSF `finding_info` object — the heart of every Findings-class event and the
 * source of the title, description, id and timestamps the UI header renders.
 */
export interface OcsfFindingInfo extends OcsfObject {
  title?: string;
  desc?: string;
  uid?: string;
  types?: string[];
  analytic?: OcsfAnalytic;
  created_time?: number;
  created_time_dt?: string;
  first_seen_time?: number;
  first_seen_time_dt?: string;
  last_seen_time?: number;
  last_seen_time_dt?: string;
  modified_time?: number;
  modified_time_dt?: string;
  related_events?: OcsfObject[];
  src_url?: string;
}

/**
 * OCSF `resource_details` entry (`resources[]`).
 *
 * NOTE: class 2005 (Incident Finding) has NO `resources` attribute at all, so
 * every consumer must tolerate `finding.resources === undefined`.
 */
export interface OcsfResource extends OcsfObject {
  type?: string;
  uid?: string;
  uid_alt?: string;
  name?: string;
  region?: string;
  cloud_partition?: string;
  owner?: OcsfObject;
  criticality?: string;
  data?: OcsfObject;
  labels?: string[];
}

/** OCSF `remediation` object. */
export interface OcsfRemediation extends OcsfObject {
  desc?: string;
  references?: string[];
  kb_article_list?: OcsfObject[];
}

/** OCSF `observable` entry. */
export interface OcsfObservable extends OcsfObject {
  name?: string;
  type?: string;
  type_id?: number;
  value?: string;
}

/**
 * A Findings-category OCSF event.
 *
 * Deliberately loose: the declared members are the attributes that genuinely
 * exist across the finding classes, and the index signature admits every
 * class-specific attribute (`vulnerabilities`, `compliance`, `data_security`,
 * `evidences`, `incident_uid`, `access_analysis_result`, ...) as `unknown`.
 * Narrow those with the helpers in "@/ocsf/paths".
 */
export interface OcsfFinding extends OcsfObject {
  // Classification — always present.
  category_uid?: number;
  category_name?: string;
  class_uid?: number;
  class_name?: string;
  type_uid?: number;
  type_name?: string;
  activity_id?: number;
  activity_name?: string;

  // Severity / status sibling pairs.
  severity?: string;
  severity_id?: number;
  status?: string;
  status_id?: number;
  status_code?: string;
  status_detail?: string;

  // Occurrence time.
  time?: number;
  time_dt?: string;
  start_time?: number;
  start_time_dt?: string;
  end_time?: number;
  end_time_dt?: string;

  // Scoring siblings.
  confidence?: string;
  confidence_id?: number;
  confidence_score?: number;
  impact?: string;
  impact_id?: number;
  impact_score?: number;
  risk_level?: string;
  risk_level_id?: number;
  risk_score?: number;

  // Common structures.
  metadata?: OcsfMetadata;
  finding_info?: OcsfFindingInfo;
  cloud?: OcsfCloud;
  remediation?: OcsfRemediation;
  /** Absent entirely on class 2005 (Incident Finding). Always guard. */
  resources?: OcsfResource[];
  observables?: OcsfObservable[];
  vendor_attributes?: OcsfObject;
  comment?: string;
  message?: string;
  count?: number;
  raw_data?: string;
  unmapped?: OcsfObject;
}

// ---- Panels ---------------------------------------------------------------

/**
 * The SINGLE prop every finding panel receives. Panels must not take any other
 * prop — App.tsx renders them as `<Panel finding={descriptor.data} />`.
 */
export interface FindingPanelProps {
  finding: OcsfFinding;
}

/** The exact type every panel module must export. */
export type FindingPanel = React.FC<FindingPanelProps>;

// ---- Samples --------------------------------------------------------------

/**
 * One entry in the sample registry (src/samples/index.ts). One descriptor ==
 * one item in the side navigation == one rendered panel.
 */
export interface SampleDescriptor {
  /** Stable slug, unique across the whole registry. Used as the nav href. */
  id: string;
  /** OCSF class_uid. MUST match `data.class_uid`. Groups the nav sections. */
  classUid: OcsfClassUid;
  /** OCSF class_name, e.g. "Compliance Finding". MUST match `data.class_name`. */
  className: string;
  /** Primary nav label, e.g. "KMS key decryption on all keys". */
  navLabel: string;
  /**
   * Secondary nav text. Carries the legacy AWS Security Hub bucket name, e.g.
   * "Posture management" / "Package vulnerability" / "Network reachability".
   */
  navSubtitle: string;
  /** Optional description of the sample provenance; separate from producer metadata. */
  sourceLabel?: string;
  /** The OCSF finding document itself. */
  data: OcsfFinding;
  /**
   * The panel component that renders this sample. Supplying it here is the
   * indirection that keeps App.tsx free of any switch over class_uid.
   */
  panel: FindingPanel;
}

/** The 7 active OCSF Findings classes. 2001 is deprecated and excluded. */
export type OcsfClassUid = 2002 | 2003 | 2004 | 2005 | 2006 | 2007 | 2008;

