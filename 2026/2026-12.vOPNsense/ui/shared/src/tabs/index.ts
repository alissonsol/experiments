// Requirements: GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42497b90-2dc7-45d1-8375-e4c387e3cbae
// Tab modules in the fixed order Monitoring, Configuration, Filtering,
// Proxy. Both entries import this list, so tab parity is structural.
import type { TabModule } from '../view';
import { configurationTab } from './configuration/index';
import { filteringTab } from './filtering/index';
import { monitoringTab } from './monitoring/index';
import { proxyTab } from './proxy/index';

/** Tab modules in order. */
export const TABS: readonly TabModule[] = Object.freeze([monitoringTab, configurationTab, filteringTab, proxyTab]);
