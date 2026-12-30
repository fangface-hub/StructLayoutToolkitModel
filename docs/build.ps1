$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$latexRoot = Join-Path $PSScriptRoot "_build/latex"

Push-Location $repoRoot
try {
    & uv run --locked --group docs python -m sphinx -W -b html docs docs/_build/html
    if ($LASTEXITCODE -ne 0) {
        throw "Sphinx HTML build failed with exit code $LASTEXITCODE."
    }

    & uv run --locked --group docs python -m sphinx -W -b latex docs docs/_build/latex
    if ($LASTEXITCODE -ne 0) {
        throw "Sphinx LaTeX build failed with exit code $LASTEXITCODE."
    }

    Push-Location $latexRoot
    try {
        & latexmk -silent -pdf sltmodel.tex
        if ($LASTEXITCODE -ne 0) {
            throw "latexmk failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }

    Copy-Item `
        (Join-Path $latexRoot "sltmodel.pdf") `
        (Join-Path $PSScriptRoot "_build/html/sltmodel.pdf")
}
finally {
    Pop-Location
}
