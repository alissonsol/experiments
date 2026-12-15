// Requirements: CFG-001, CFG-002, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42af0e63-11e6-47be-83cc-f3a74a465a69
// Configuration tab (design 21.2): the setup wizard while unconfigured,
// then the configuration sections in the order of the route table.
import { routeDef } from '../../routes';
import type { TabModule, ViewFactory } from '../../view';
import { sectionView } from './sections';
import { setupView } from './setup';

const views: Record<string, ViewFactory> = {};
for (const v of routeDef('configuration').views) views[v.id] = v.id === 'setup' ? setupView : sectionView(v.id);

/** The Configuration tab. */
export const configurationTab: TabModule = Object.freeze({ tab: 'configuration', views: Object.freeze(views) });
