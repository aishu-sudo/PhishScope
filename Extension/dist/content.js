/*
 * ATTENTION: The "eval" devtool has been used (maybe by default in mode: "development").
 * This devtool is neither made for production nor for readable output files.
 * It uses "eval()" calls to create a separate source file in the browser devtools.
 * If you are trying to read the output file, select a different devtool (https://webpack.js.org/configuration/devtool/)
 * or disable the default devtool with "devtool: false".
 * If you are looking for production-ready output files, see mode: "production" (https://webpack.js.org/configuration/mode/).
 */
/******/ (() => { // webpackBootstrap
/******/ 	var __webpack_modules__ = ({

/***/ "./src/content/content-script.js"
/*!***************************************!*\
  !*** ./src/content/content-script.js ***!
  \***************************************/
() {

eval("{// PhishScope content script.\n//\n// The dismissable in-page banner has been removed. RED and YELLOW\n// results now both redirect to warning.html (see service-worker.js),\n// so there is no longer an in-page alert for this script to render.\n// Kept as an empty listener in case a future feature needs to message\n// into the page again.\n\nchrome.runtime.onMessage.addListener(msg => {\n  // Currently unused — RED/YELLOW both go through warning.html.\n});\n\n//# sourceURL=webpack://phishscope-extension/./src/content/content-script.js?\n}");

/***/ }

/******/ 	});
/************************************************************************/
/******/ 	
/******/ 	// startup
/******/ 	// Load entry module and return exports
/******/ 	// This entry module can't be inlined because the eval devtool is used.
/******/ 	let __webpack_exports__ = {};
/******/ 	__webpack_modules__["./src/content/content-script.js"]();
/******/ 	
/******/ })()
;