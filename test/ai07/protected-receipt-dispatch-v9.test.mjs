import test from 'node:test';
import {cases,exercise} from './protected-receipt-single-chain-v11.mjs';
for(const mode of cases)test('single protected terminal chain: '+mode,()=>exercise(mode));
