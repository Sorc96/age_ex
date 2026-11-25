exclude =
  if System.find_executable("age") && System.find_executable("age-keygen"),
    do: [],
    else: [:age_cli]

ExUnit.start(exclude: exclude)
