import type { ReactNode } from "react";

import { safeUrl } from "../format";

/** A link to another site, opened safely in a new tab. Unsafe URLs render as text. */
export function ExternalLink({ href, children }: { href: string; children?: ReactNode }) {
  const url = safeUrl(href);
  if (!url) return <span>{children ?? href}</span>;
  return (
    <a href={url} target="_blank" rel="noopener noreferrer">
      {children ?? href}
    </a>
  );
}
