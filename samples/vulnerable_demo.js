/* Intentionally vulnerable sample for SecureLens demonstrations. Do not execute. */

const childProcess = require("child_process");

function renderAndRun(req) {
  const userValue = req.query.value;
  document.querySelector("#result").innerHTML = userValue;
  childProcess.exec("printf " + userValue);
}

// This file is test data. SecureLens reads it as text and never imports it.
