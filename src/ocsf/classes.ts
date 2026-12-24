// ---------------------------------------------------------------------------
// The OCSF Findings class registry.
//
// This file is what makes the app legibly a mirror of
// https://schema.ocsf.io/1.10.0/categories/findings — every active class in the
// Findings category (category_uid 2) appears here exactly once, in class_uid
// order, with its tab structure and the legacy AWS Security Hub bucket(s) it
// maps to.
//
// Two taxonomies, layered not conflicting:
//   * class_uid is the SOURCE OF TRUTH for schema structure.
//   * The Security Hub "bucket" is a product-view subdivision layered on top.
//     One class can map to SEVERAL buckets (2002 covers Package vulnerability,
//     Code vulnerability and Network reachability).
// ---------------------------------------------------------------------------

import type { OcsfClassUid } from "@/types";

/** The OCSF Findings category. */
export const FINDINGS_CATEGORY_UID = 2;
export const FINDINGS_CATEGORY_NAME = "Findings";

/**
 * Class 2001 "Security Finding" is DEPRECATED in OCSF (since 1.1.0, superseded
 * by the specialised classes 2002-2008). It is intentionally unrepresented in
 * this app: no registry entry, no sample, no panel. Surface this note in the UI
 * rather than silently omitting the class.
 */
export const DEPRECATED_CLASS_NOTE = {
  classUid: 2001,
  className: "Security Finding",
  reason:
    "Deprecated in OCSF and superseded by the specialised Findings classes 2002-2008. Intentionally not represented in this app.",
} as const;

/**
 * The AWS Security Hub product-view buckets.
 *
 * The first seven are the legacy buckets from rules.json rule 1. "Application
 * security" and "IAM analysis" are newer views that extend the Vulnerabilities
 * and Posture management product views respectively (see `bucketNote`).
 */
export type SecurityHubBucket =
  | "Package vulnerability"
  | "Code vulnerability"
  | "Network reachability"
  | "Threat"
  | "Bucket policy"
  | "Sensitive data"
  | "Posture management"
  | "Application security"
  | "IAM analysis";

/** One entry in the class registry. */
export interface OcsfClassDefinition {
  classUid: OcsfClassUid;
  className: string;
  /** One-line description of what the class represents. */
  desc: string;
  /**
   * Security Hub bucket(s) this class maps to. Order is presentation order.
   * Never discard this — it is secondary labelling in the nav and headers.
   */
  buckets: readonly SecurityHubBucket[];
  /** Free-text caveat about how the bucket relates to the product view. */
  bucketNote?: string;
  /**
   * The class-specific tab that sits BETWEEN Overview and Resources, or null
   * when the class only warrants Overview + Resources (rules.json rule 3).
   *
   * For class 2002 this is BUCKET-DEPENDENT: only the Package vulnerability
   * bucket gets a Vulnerability tab. Resolve it with
   * getCategoryTabNameForBucket() rather than reading this field directly.
   */
  categoryTabName: string | null;
  /**
   * Buckets that do NOT get the class-specific tab, per rules.json rule 3
   * ("limited information content"). Empty for most classes.
   */
  bucketsWithoutCategoryTab?: readonly SecurityHubBucket[];
}

/** All 7 active Findings classes, in class_uid order. */
export const OCSF_FINDING_CLASSES: readonly OcsfClassDefinition[] = [
  {
    classUid: 2002,
    className: "Vulnerability Finding",
    desc: "A vulnerability detected on a resource, such as a vulnerable software package, insecure code, or a network path reachable from the internet.",
    buckets: ["Package vulnerability", "Code vulnerability", "Network reachability"],
    categoryTabName: "Vulnerability",
    // rules.json rule 3: only Package vulnerability gets the Vulnerability tab.
    bucketsWithoutCategoryTab: ["Code vulnerability", "Network reachability"],
  },
  {
    classUid: 2003,
    className: "Compliance Finding",
    desc: "The result of evaluating a resource against a compliance control, config rule, or security standard.",
    buckets: ["Posture management"],
    // Overview + Resources only: limited information content (rules.json rule 3).
    categoryTabName: null,
  },
  {
    classUid: 2004,
    className: "Detection Finding",
    desc: "A detection reported by a security analytic — threat activity, anomalous behaviour, or a risky configuration such as a permissive bucket policy.",
    buckets: ["Threat", "Bucket policy"],
    categoryTabName: "Threat",
  },
  {
    classUid: 2005,
    className: "Incident Finding",
    desc: "An incident that groups and tracks one or more related findings through its lifecycle. Note: this class has no `resources` attribute.",
    buckets: [],
    bucketNote:
      "No legacy Security Hub bucket: an incident is a container for findings rather than a finding type in the product view.",
    categoryTabName: "Findings",
  },
  {
    classUid: 2006,
    className: "Data Security Finding",
    desc: "Sensitive data discovered in a data store, reported by a data classification job.",
    buckets: ["Sensitive data"],
    categoryTabName: "Sensitive data",
  },
  {
    classUid: 2007,
    className: "Application Security Posture Finding",
    desc: "A security posture weakness in an application or its software supply chain, such as a risky CI/CD configuration or a code-repository control gap.",
    buckets: ["Application security"],
    bucketNote: "Extends the Vulnerabilities product view.",
    categoryTabName: "Application",
  },
  {
    classUid: 2008,
    className: "IAM Analysis Finding",
    desc: "The result of analysing identity and access management policies — external access, unused access, or overly permissive grants.",
    buckets: ["IAM analysis"],
    bucketNote: "Extends the Posture management product view.",
    // rules.json capitalises this tab "Access Analysis".
    categoryTabName: "Access Analysis",
  },
] as const;

/** Look up a class definition by class_uid. Returns undefined when unknown. */
export function getClassDefinition(
  classUid: number | undefined,
): OcsfClassDefinition | undefined {
  if (typeof classUid !== "number") {
    return undefined;
  }
  return OCSF_FINDING_CLASSES.find((c) => c.classUid === classUid);
}

/**
 * Nav / header section title for a class, e.g. "Vulnerability Finding (2002)".
 * Falls back gracefully for an unregistered class_uid.
 */
export function formatClassTitle(classUid: number | undefined): string {
  const def = getClassDefinition(classUid);
  if (def) {
    return `${def.className} (${def.classUid})`;
  }
  return typeof classUid === "number" ? `Unknown class (${classUid})` : "Unknown class";
}

/** The class-specific tab name for a class, or null for Overview + Resources only. */
export function getCategoryTabName(classUid: number | undefined): string | null {
  return getClassDefinition(classUid)?.categoryTabName ?? null;
}

/**
 * The class-specific tab name for a class AS SEEN THROUGH A BUCKET, or null when
 * that bucket only warrants Overview + Resources.
 *
 * This exists because class 2002 is bucket-dependent (rules.json rule 3):
 *   getCategoryTabNameForBucket(2002, "Package vulnerability") -> "Vulnerability"
 *   getCategoryTabNameForBucket(2002, "Code vulnerability")    -> null
 *   getCategoryTabNameForBucket(2002, "Network reachability")  -> null
 *
 * Panels for class 2002 MUST use this (passing their sample's navSubtitle)
 * rather than getCategoryTabName, or a Code vulnerability sample will
 * incorrectly grow a Vulnerability tab.
 */
export function getCategoryTabNameForBucket(
  classUid: number | undefined,
  bucket: string | undefined,
): string | null {
  const def = getClassDefinition(classUid);
  if (!def) {
    return null;
  }
  if (
    bucket !== undefined &&
    def.bucketsWithoutCategoryTab?.some((b) => b === bucket)
  ) {
    return null;
  }
  return def.categoryTabName;
}

/** Human-readable bucket list for a class, e.g. "Threat, Bucket policy". */
export function formatBuckets(classUid: number | undefined): string | null {
  const def = getClassDefinition(classUid);
  if (!def || def.buckets.length === 0) {
    return null;
  }
  return def.buckets.join(", ");
}

/**
 * OCSF `type_uid` is defined as `class_uid * 100 + activity_id`. Exposed so
 * sample authors can assert their data is well-formed.
 */
export function computeTypeUid(classUid: number, activityId: number): number {
  return classUid * 100 + activityId;
}

