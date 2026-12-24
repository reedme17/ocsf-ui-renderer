// Cloudscape global styles MUST be imported before anything renders so its
// CSS reset and design-token custom properties apply to the whole tree.
import "@cloudscape-design/global-styles/index.css";
import { setThemeClass, Theme } from "@cloudscape-design/global-styles";
import {
  colorBorderDividerDefault, colorBorderDividerSecondary, colorTextBodySecondary,
  colorBorderItemSelected, fontFamilyMonospace, fontSizeBodyS,
  spaceScaledL, spaceScaledM, spaceScaledS, spaceScaledXs, spaceScaledXxs,
} from "@cloudscape-design/design-tokens";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "@/App";

setThemeClass(Theme.OneTheme);
const tokens = {
  "--ocsf-divider": colorBorderDividerDefault,
  "--ocsf-divider-subtle": colorBorderDividerSecondary,
  "--ocsf-text-secondary": colorTextBodySecondary,
  "--ocsf-highlight": colorBorderItemSelected,
  "--ocsf-mono": fontFamilyMonospace,
  "--ocsf-small": fontSizeBodyS,
  "--ocsf-space-l": spaceScaledL,
  "--ocsf-space-m": spaceScaledM,
  "--ocsf-space-s": spaceScaledS,
  "--ocsf-space-xs": spaceScaledXs,
  "--ocsf-space-xxs": spaceScaledXxs,
};
for (const [name, value] of Object.entries(tokens)) document.body.style.setProperty(name, value);

const container = document.getElementById("root");
if (!container) {
  throw new Error('OCSF UI Renderer: could not find the #root element in index.html');
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

