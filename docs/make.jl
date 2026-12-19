using Keyring
using Documenter

DocMeta.setdocmeta!(Keyring, :DocTestSetup, :(using Keyring); recursive=true)

makedocs(;
    modules=[Keyring],
    authors="Alec Loudenback <alecloudenback@gmail.com> and contributors",
    sitename="Keyring.jl",
    format=Documenter.HTML(;
        canonical="https://alecloudenback.github.io/Keyring.jl",
        edit_link="main",
        assets=String[],
    ),
    pages=[
        "Home" => "index.md",
        "Usage" => "usage.md",
        "Use a GitHub token" => "github.md",
        "Migrating from 1.x" => "migration.md",
        "API reference" => "api.md",
    ],
)

if get(ENV, "KEYRING_DEPLOY", "") == "true"
    deploydocs(;
        repo="github.com/alecloudenback/Keyring.jl",
        devbranch="main",
    )
end
