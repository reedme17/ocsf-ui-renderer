import inventory from "./schema-inventory.json" with { type: "json" };

export const TARGET_SCHEMA_VERSION = inventory.version;
export const TESTED_SCHEMA_VERSIONS = ["1.9.0", TARGET_SCHEMA_VERSION] as const;

export interface AttributeDefinition {
  label: string;
  type: string;
  array: boolean;
  requirement?: string;
  enum?: Record<string, string>;
}
export interface SchemaClassDefinition {
  name: string;
  attributes: Record<string, AttributeDefinition>;
  profiles: string[];
}
const classes: Record<string, SchemaClassDefinition> = inventory.classes;

export function getSchemaClass(uid: number | undefined): SchemaClassDefinition | undefined {
  return uid === undefined ? undefined : classes[String(uid)];
}

export function getEnumCaption(classUid: number | undefined, path: string, id: unknown): string | undefined {
  return typeof id === "number" && Number.isInteger(id)
    ? getSchemaClass(classUid)?.attributes[path]?.enum?.[String(id)] : undefined;
}
