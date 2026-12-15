// Requirements: LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4269571c-feff-41db-a392-c3838ea8b3a2
// Vitest setup: pins the host display zone to UTC so timestamp assertions
// do not depend on the time zone of the machine running the tests. Tests
// of the zone handling itself select other zones explicitly.
import { setHostZone } from '../src/time';

setHostZone('UTC');
