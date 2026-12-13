.PHONY: native test run cli
native:
	python3 native/build.py
test:
	python3 -m unittest discover -s tests -t .
run:
	python3 main.py
cli:
	python3 main.py --cli --all
