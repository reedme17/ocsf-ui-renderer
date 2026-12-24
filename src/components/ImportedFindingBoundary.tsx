import { Component, type ReactNode } from "react";
import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import type { OcsfFinding } from "@/types";

export class ImportedFindingBoundary extends Component<
  { finding: OcsfFinding; children: ReactNode },
  { failed: boolean; previous: OcsfFinding }
> {
  state = { failed: false, previous: this.props.finding };
  static getDerivedStateFromProps(props: { finding: OcsfFinding }, state: { previous: OcsfFinding }) {
    return props.finding !== state.previous ? { failed: false, previous: props.finding } : null;
  }
  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }
  render(): ReactNode {
    if (!this.state.failed) return this.props.children;
    return (
      <Alert type="warning" header="This finding could not be rendered">
        The document may contain a shape unsupported by this renderer. Its original JSON is available below.
        <Box variant="pre">{JSON.stringify(this.props.finding, null, 2)}</Box>
      </Alert>
    );
  }
}
