# The one target that the chart gate calls. CHART is the folder of the chart under test.
.PHONY: ci-chart-tests
ci-chart-tests:
	@[ "$(CHART)" != app-lib ] || { t="$$(mktemp -d)" && cp -r app-lib/tests/lib-user/. "$$t" && mkdir "$$t/charts" && cp -r app-lib "$$t/charts/" && helm template t "$$t" | grep -q "app.kubernetes.io/name"; s=$$?; rm -rf "$$t"; exit $$s; }
