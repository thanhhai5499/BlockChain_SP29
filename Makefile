# Build every deck of the course.
#   make            -> all six weekly decks, the project decks, the handbook, copy PDFs to pdf/
#   make week03     -> a single week
#   make project    -> project overview, sub-project deck and handbook
#   make clean      -> remove LaTeX auxiliary files
COMMON  := $(CURDIR)/common
export TEXINPUTS := $(COMMON)//:
export BIBINPUTS := $(COMMON)//:

LATEXMK := latexmk -pdf -interaction=nonstopmode -halt-on-error -file-line-error -cd -silent
WEEKS   := week01 week02 week03 week04 week05 week06
PROJECT := project/project-overview.tex project/subprojects-deck.tex project/subprojects-handbook.tex

.PHONY: all weeks $(WEEKS) project publish clean distclean

all: weeks project publish

weeks: $(WEEKS)

$(WEEKS):
	$(LATEXMK) weeks/$@/$@.tex

project:
	$(LATEXMK) $(PROJECT)

publish:
	mkdir -p pdf
	-cp weeks/week*/week*.pdf pdf/ 2>/dev/null
	-cp project/*.pdf pdf/ 2>/dev/null

clean:
	-latexmk -c -cd weeks/*/week*.tex $(PROJECT)
	-rm -f weeks/*/*.{nav,snm,vrb,bbl,run.xml} project/*.{nav,snm,vrb,bbl,run.xml}

distclean: clean
	-latexmk -C -cd weeks/*/week*.tex $(PROJECT)
