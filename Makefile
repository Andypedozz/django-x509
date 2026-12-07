.PHONY: dev

dev:
	python ./tests/manage.py runserver

test:
	python runtests.py
