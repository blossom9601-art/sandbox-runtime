// The native v1 descriptor distinguishes protocol support from an active backend.
import {NativeRuntimeApi} from '../src/native/api.js';
const observed = new NativeRuntimeApi().describe();
if (observed.schema !== 'sandbox.native.api/v1') throw new Error('Unsupported Runtime contract');
console.log(JSON.stringify(observed));
