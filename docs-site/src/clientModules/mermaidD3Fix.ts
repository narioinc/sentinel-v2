// Ensures d3-transition attaches `.transition()` onto d3-selection's prototype
// so Mermaid v11 diagram hover tooltips never throw `tooltipElem.transition is not a function`
// under Webpack / Docusaurus bundling.
import { transition } from 'd3-transition';
import { selection } from 'd3-selection';

if (typeof window !== 'undefined' && selection?.prototype && !(selection.prototype as { transition?: unknown }).transition) {
  (selection.prototype as { transition?: unknown }).transition = transition;
}
