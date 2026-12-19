import { useEffect, useState } from "react";

const KEY = "fusen_active_org";
const EVENT = "fusen-org-change";

export function getActiveOrg(): string {
  try { return localStorage.getItem(KEY) || ""; } catch { return ""; }
}

export function setActiveOrg(id: string): void {
  try {
    if (id) localStorage.setItem(KEY, id);
    else localStorage.removeItem(KEY);
  } catch { /* storage disabled */ }
  window.dispatchEvent(new CustomEvent(EVENT, { detail: id }));
}

export function useActiveOrg(): string {
  const [org, setOrg] = useState(getActiveOrg());
  useEffect(() => {
    const fn = (e: Event) => setOrg((e as CustomEvent<string>).detail || "");
    window.addEventListener(EVENT, fn);
    return () => window.removeEventListener(EVENT, fn);
  }, []);
  return org;
}
