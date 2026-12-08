// Interactive Fullscreen Zoom & Pan Lightbox for all Mermaid SVG diagrams
// Works automatically on initial load and Docusaurus SPA route transitions.

function openDiagramLightbox(sourceSvg: SVGSVGElement) {
  const existing = document.getElementById('sentinel-mermaid-lightbox');
  if (existing) existing.remove();

  const overlay = document.createElement('div');
  overlay.id = 'sentinel-mermaid-lightbox';
  overlay.className = 'sentinel-lightbox-overlay';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-label', 'Expanded diagram viewer');

  const toolbar = document.createElement('div');
  toolbar.className = 'sentinel-lightbox-toolbar';

  let scale = 1.4;
  let tx = 0;
  let ty = 0;

  const stage = document.createElement('div');
  stage.className = 'sentinel-lightbox-stage';

  const cloned = sourceSvg.cloneNode(true) as SVGSVGElement;
  // Remove restrictive inline max-width so SVG scales cleanly at any magnification
  cloned.style.maxWidth = 'none';
  cloned.style.height = 'auto';
  const viewBox = cloned.viewBox?.baseVal;
  if (viewBox && viewBox.width > 0) {
    cloned.style.width = `${Math.max(viewBox.width, 900)}px`;
  } else {
    cloned.style.width = '1100px';
  }
  cloned.classList.add('sentinel-lightbox-svg');

  const zoomLabel = document.createElement('span');
  zoomLabel.className = 'sentinel-lightbox-zoom-label';

  const applyTransform = () => {
    cloned.style.transform = `translate(${tx}px, ${ty}px) scale(${scale})`;
    zoomLabel.textContent = `${Math.round(scale * 100)}%`;
  };

  const makeBtn = (label: string, title: string, onClick: () => void) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'sentinel-lightbox-btn';
    b.textContent = label;
    b.title = title;
    b.addEventListener('click', (e) => {
      e.stopPropagation();
      onClick();
    });
    return b;
  };

  const close = () => {
    document.removeEventListener('keydown', onKeyDown);
    overlay.remove();
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Escape') close();
    else if (e.key === '+' || e.key === '=') {
      scale = Math.min(5, scale + 0.25);
      applyTransform();
    } else if (e.key === '-') {
      scale = Math.max(0.35, scale - 0.25);
      applyTransform();
    } else if (e.key === '0') {
      scale = 1;
      tx = 0;
      ty = 0;
      applyTransform();
    }
  };

  toolbar.appendChild(
    makeBtn('−', 'Zoom out (-)', () => {
      scale = Math.max(0.35, scale - 0.25);
      applyTransform();
    })
  );
  toolbar.appendChild(zoomLabel);
  toolbar.appendChild(
    makeBtn('+', 'Zoom in (+)', () => {
      scale = Math.min(5, scale + 0.25);
      applyTransform();
    })
  );
  toolbar.appendChild(
    makeBtn('Reset', 'Reset zoom & position (0)', () => {
      scale = 1;
      tx = 0;
      ty = 0;
      applyTransform();
    })
  );

  const hint = document.createElement('span');
  hint.className = 'sentinel-lightbox-hint';
  hint.textContent = 'Scroll to zoom · Drag to pan · Esc to close';
  toolbar.appendChild(hint);

  toolbar.appendChild(makeBtn('✕ Close', 'Close (Esc)', close));

  // Mouse wheel zoom
  stage.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault();
      const delta = e.deltaY < 0 ? 0.15 : -0.15;
      scale = Math.min(5, Math.max(0.35, scale + delta));
      applyTransform();
    },
    { passive: false }
  );

  // Drag to pan
  let dragging = false;
  let startX = 0;
  let startY = 0;

  stage.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    dragging = true;
    startX = e.clientX - tx;
    startY = e.clientY - ty;
    stage.classList.add('is-dragging');
    stage.setPointerCapture(e.pointerId);
  });

  stage.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    tx = e.clientX - startX;
    ty = e.clientY - startY;
    applyTransform();
  });

  const endDrag = () => {
    dragging = false;
    stage.classList.remove('is-dragging');
  };
  stage.addEventListener('pointerup', endDrag);
  stage.addEventListener('pointercancel', endDrag);

  // Backdrop click closes only if user didn't drag
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) close();
  });

  stage.appendChild(cloned);
  overlay.appendChild(toolbar);
  overlay.appendChild(stage);
  document.body.appendChild(overlay);
  document.addEventListener('keydown', onKeyDown);

  // Auto-fit initial scale nicely to viewport width
  if (viewBox && viewBox.width > 0) {
    const availW = window.innerWidth * 0.88;
    const availH = (window.innerHeight - 90) * 0.88;
    const renderedW = Math.max(viewBox.width, 900);
    const renderedH = (viewBox.height / viewBox.width) * renderedW;
    scale = Math.min(2.2, Math.max(0.7, Math.min(availW / renderedW, availH / renderedH)));
  }
  applyTransform();
}

function enhanceMermaidDiagrams() {
  if (typeof document === 'undefined') return;

  const containers = document.querySelectorAll<HTMLElement>('.docusaurus-mermaid-container');
  containers.forEach((container) => {
    if (container.dataset.sentinelZoomBound === 'true') return;
    const svg = container.querySelector<SVGSVGElement>('svg');
    if (!svg) return;

    container.dataset.sentinelZoomBound = 'true';
    container.classList.add('sentinel-mermaid-zoomable');

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sentinel-mermaid-expand-btn';
    btn.textContent = '⤢ Expand / Zoom';
    btn.title = 'Open diagram in fullscreen with zoom & pan';
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      openDiagramLightbox(svg);
    });

    svg.style.cursor = 'zoom-in';
    svg.addEventListener('click', () => openDiagramLightbox(svg));

    container.appendChild(btn);
  });
}

if (typeof window !== 'undefined') {
  const observer = new MutationObserver(() => enhanceMermaidDiagrams());
  const start = () => {
    enhanceMermaidDiagrams();
    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true });
    }
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
}

export function onRouteDidUpdate() {
  setTimeout(enhanceMermaidDiagrams, 150);
  setTimeout(enhanceMermaidDiagrams, 600);
}
