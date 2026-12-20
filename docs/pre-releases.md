# Trying a pre-release / Tester une pré-version

## Français

Une fois la bêta publiée, ouvrez une branche de test dans `status-page`, `pxe-tools` ou `Display-Control` et suivez les étapes correspondant au gestionnaire de paquets de l’application.

- **Cargo.** Dans les dépendances du `Cargo.toml` de l’application, utilisez `one-auth = "=0.3.0-beta.1"` pour installer la bêta depuis crates.io. Si la dépendance est déclarée sous forme de table, gardez les options de fonctionnalités. Lancez `cargo check` pour actualiser `Cargo.lock`.
- **npm.** Lancez `npm install @twtcloud/one-auth@next` dans l’application. `next` pointe vers la bêta proposée à l’essai et `package-lock.json` enregistre la version exacte installée. Les versions finales sont publiées sur `latest`.

Commitez le manifeste et le fichier de verrouillage de l’application sur sa branche de test. Vérifiez la version résolue dans le fichier de verrouillage, lancez les tests de l’application et essayez la connexion dans son environnement de test.

Quand la version finale `0.3.0` est disponible, remplacez la contrainte Cargo par `one-auth = "0.3.0"` et relancez `cargo check`. Avec npm, lancez `npm install @twtcloud/one-auth@0.3.0`. Vérifiez que le fichier de verrouillage contient `0.3.0`, rejouez les tests et commitez la mise à jour.

## English

Once the beta is published, open a test branch in `status-page`, `pxe-tools`, or `Display-Control` and follow the steps for the application's package manager.

- **Cargo.** In the application's `Cargo.toml` dependencies, use `one-auth = "=0.3.0-beta.1"` to install the beta from crates.io. If the dependency is declared as a table, keep its feature options. Run `cargo check` to update `Cargo.lock`.
- **npm.** Run `npm install @twtcloud/one-auth@next` in the application. `next` points to the beta available for testing, and `package-lock.json` records the exact installed version. Final releases are published to `latest`.

Commit the application's manifest and lockfile on its test branch. Check the resolved version in the lockfile, run the application's tests, and try a sign-in in its test environment.

When the final `0.3.0` is available, change the Cargo requirement to `one-auth = "0.3.0"` and run `cargo check` again. For npm, run `npm install @twtcloud/one-auth@0.3.0`. Check that the lockfile contains `0.3.0`, rerun the tests, and commit the update.
