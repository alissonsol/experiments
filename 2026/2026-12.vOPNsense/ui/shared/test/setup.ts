// Requirements: LOG-001
// Vitest setup: pins the host display zone to UTC so timestamp assertions
// do not depend on the time zone of the machine running the tests. Tests
// of the zone handling itself select other zones explicitly.
import { setHostZone } from '../src/time';

setHostZone('UTC');
