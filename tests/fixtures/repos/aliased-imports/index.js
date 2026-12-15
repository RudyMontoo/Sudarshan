// DT-5 fixture: every JS import/call shape the extractor resolves.
// Not a runnable program -- never executed, only parsed.

import yaml from "yaml";
import * as y from "yaml";
import { load } from "yaml";
import { load as l } from "yaml";
const yaml2 = require("yaml");
const { load: l2 } = require("yaml");

yaml.load(a);
y.load(a);
load(a);
l(a);
yaml2.load(a);
l2(a);
