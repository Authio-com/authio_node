import { version } from "../package.json";

/** Sent on every request so Authio can tell which library and version called. */
export const SDK = `node/${version}`;
export const USER_AGENT = `authio-node/${version}`;
