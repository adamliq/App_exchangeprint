// lexicons.py in the browser: the word lists and address ranges, as exported from Python.
import TABLES from "./generated/tables.json" with { type: "json" };

export const { LURES, STRONG_LURES, MONEY_LURES, BRANDS, FREEMAIL, TWO_LEVEL_SUFFIXES, MICROSOFT_RANGES,
  PRIVATE_RANGES, CONFUSABLES, CONFUSABLE_PAIRS, LOOKS_LIKE_I, INVISIBLE, DIGIT_ZEROS } = TABLES;
