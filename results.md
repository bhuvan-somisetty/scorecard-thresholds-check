# Thresholds check: results

- Roots: 29 (PYPI 14, NPM 15); well-scored (overall >= 7): 12
- Well-scored roots: requests (7.7), flask (7.1), pandas (7.3), scikit-learn (9.4), celery (7.1), pytest (7.9), black (7.9), matplotlib (9.1), express (8.9), axios (7.4), webpack (7.2), @angular/core (7.7)
- Dependency versions (direct + transitive, counted per root): 835; with a Scorecard result: 582 (70%)

| Definition of a weak dependency | Well-scored roots with at least one weak dependency | Share |
|---|---|---|
| Overall score < 3 | 4 of 12 | 33% |
| Overall score < 4 | 4 of 12 | 33% |
| Overall score < 5 | 6 of 12 | 50% |
| Overall score < 6 | 9 of 12 | 75% |
| Maintained check < 3 | 8 of 12 | 67% |
| Code-Review check < 3 | 8 of 12 | 67% |
| Known OSV vulnerability in the used version | 1 of 12 | 8% |
| Overall < 4 OR known OSV vulnerability | 4 of 12 | 33% |

Which well-scored roots are counted, with some of their weak dependencies:

- Overall score < 3: celery (click-plugins); express (bytes, cookie-signature, debug, depd, ...); axios (asynckit, combined-stream, debug, delayed-stream); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...)
- Overall score < 4: celery (click-plugins, six, tzlocal); express (bytes, cookie-signature, debug, depd, ...); axios (asynckit, combined-stream, debug, delayed-stream, ...); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...)
- Overall score < 5: scikit-learn (cloudpickle); celery (click-plugins, prompt-toolkit, six, tzlocal); matplotlib (cycler); express (bytes, cookie-signature, debug, depd, ...); axios (asynckit, combined-stream, debug, delayed-stream, ...); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...)
- Overall score < 6: flask (itsdangerous); scikit-learn (cloudpickle, threadpoolctl); celery (amqp, click-plugins, prompt-toolkit, six, ...); pytest (pygments); matplotlib (contourpy, cycler, fonttools, kiwisolver, ...); express (bytes, cookie-signature, debug, depd, ...); axios (asynckit, combined-stream, debug, delayed-stream, ...); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...); @angular/core (tslib)
- Maintained check < 3: flask (itsdangerous); celery (click-plugins, prompt-toolkit, six); pytest (pygments); matplotlib (cycler); express (accepts, bytes, cookie-signature, debug, ...); axios (asynckit, combined-stream, debug, delayed-stream, ...); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...); @angular/core (tslib)
- Code-Review check < 3: flask (itsdangerous, markupsafe); pandas (python-dateutil); celery (click-plugins, python-dateutil, six, tzlocal, ...); black (platformdirs); matplotlib (contourpy, python-dateutil); express (bytes, cookie-signature, depd, ee-first, ...); axios (asynckit, combined-stream, delayed-stream, es-set-tostringtag, ...); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...)
- Known OSV vulnerability in the used version: webpack (terser)
- Overall < 4 OR known OSV vulnerability: celery (click-plugins, six, tzlocal); express (bytes, cookie-signature, debug, depd, ...); axios (asynckit, combined-stream, debug, delayed-stream, ...); webpack (@jridgewell/resolve-uri, @webassemblyjs/ast, @webassemblyjs/floating-point-hex-parser, @webassemblyjs/helper-api-error, ...)

Most shared weak dependencies under "Overall < 4 OR known OSV vulnerability" (number of well-scored roots that pull each one in):

- NPM/generator-function: 2
- NPM/get-intrinsic: 2
- NPM/gopd: 2
- NPM/hasown: 2
- NPM/debug: 2
- NPM/has-symbols: 2
- PYPI/six: 1
- PYPI/tzlocal: 1
- PYPI/click-plugins: 1
- NPM/ee-first: 1
