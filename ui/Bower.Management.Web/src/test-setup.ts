import { configure } from "@testing-library/react";

// Give lazy-loaded React routes enough headroom on slower filesystems and CI workers
// without weakening any assertion.
configure({ asyncUtilTimeout: 5000 });
