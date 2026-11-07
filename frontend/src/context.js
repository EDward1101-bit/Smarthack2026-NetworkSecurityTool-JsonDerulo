import { createContext, useContext } from "react";

// Everything the steps share (language, the scan on screen, actions), so they don't
// have to pass it down by hand. Filled in by App.jsx.
export const AppContext = createContext(null);

export function useApp() {
  return useContext(AppContext);
}
