# Pipeline Monitoring · V2.1

Kolektor jednom u minutu meri stanje za `lograph-trace`. Radi kao poseban Kubernetes Deployment `lograph-monitor` u `numaflow-dev`. Grafana čita podatke preko postojećeg PostgreSQL izvora. V1 ostaje dostupan, a LoGraph, njegova pravila i ograničenje ulaza ostaju nepromenjeni. Na masteru su dovoljni Bash, standardni Linux alati i `sudo kubectl`.

## Preuzimanje iz Git-a

Pokreni na serveru iz postojećeg repozitorijuma. Novi Git radni direktorijum čuva monitoring odvojeno od lokalno izmenjenog manifesta i čita postojeći `.postgres-host` pri instalaciji. Nema potrebe za skrivanjem izmena, promenom grane u glavnom direktorijumu ili pokretanjem `deploy.sh`.

```bash
cd ~/lograph
git fetch origin codex/monitoring-v2-1
git worktree add --detach ~/lograph-monitoring FETCH_HEAD
cd ~/lograph-monitoring/monitoring
```

Za kasnija ažuriranja u izdvojenom direktorijumu koristi `git fetch origin codex/monitoring-v2-1` i `git merge --ff-only FETCH_HEAD`, zatim ponovi instalaciju kolektora. Ako se promeni JSON, ponovi uvoz u Grafanu.

## 1. Pripremi bazu jednom

Uputstvo je za prvu instalaciju. Ako je ranija V2 već kreirala šemu, zaustavi se pre instalacije i planiraj migraciju. Nova verzija koristi dodatni pogled za brisanje i drugačiju definiciju pogleda za graf.

1. U pgAdmin-u otvori Query Tool za bazu `postgres` na istom PostgreSQL serveru koji koristi LoGraph. Koristi nalog koji može da kreira uloge i šeme i da čita tabele grafa u `lograph_trace`. Ako nemaš ta prava, ovaj deo radi administrator baze.
2. Pokreni ceo `setup.sql`. Kreira šemu `lograph_monitor`, tabelu `samples`, pogled `graph_snapshot` i ulogu `lograph_metrics_writer`. Grafaninom korisniku `admin` daje pravo čitanja uzoraka. Ako ime šeme ili uloge već postoji, skripta prekida transakciju. U tom slučaju proveri postojeće objekte pre nastavka. Ako je transakcija ostala otvorena posle greške, izvrši `ROLLBACK;`.
3. U pgAdmin-u osveži **Login/Group Roles**. Izaberi **lograph_metrics_writer → Properties → Definition → Password**, postavi novu jedinstvenu lozinku i sačuvaj. Nova uloga do tada nema lozinku. Čuvaj je za instalaciju, odvojeno od fajlova. Lozinka Grafaninog naloga nije potrebna.

Kolektor dobija privilegije za upis određenih kolona i čitanje četiri zbirne vrednosti iz pogleda. Skripta mu ne dodeljuje pristup izvornim logovima. PostgreSQL mora da dozvoljava konekciju za novog korisnika iz mreže klastera. Šema je predviđena za jedan pipeline, sa najviše 1.440 uzoraka dnevno. Kolektor pri upisu čisti samo uzorke starije od 30 dana preko pogleda `expired_samples`. Nema pravo brisanja iz osnovne tabele. Ako je pauziran, čišćenje se nastavlja po povratku. Ova politika ne utiče na originalne logove, alarme ili graf.

Jednom u 15 minuta kolektor broji čvorove, veze i stanja rizika i meri veličinu šeme. Pogled proverava kada je poslednji put pokušano merenje, čak i posle restarta kolektora. U međuvremenu su polja grafa prazna, a Grafana učitava poslednje sačuvano merenje. Kartice za graf skrivaju rezultate starije od 20 minuta.

## 2. Pokreni monitoring

```bash
cd ~/lograph-monitoring/monitoring
sudo kubectl config current-context
sudo bash install.sh install "$HOME/lograph/.postgres-host"
```

Ako je grana već u glavnom repozitorijumu, možeš i iz `~/lograph/monitoring` pokrenuti `sudo bash install.sh`. Podrazumevana putanja do adrese baze je `../.postgres-host` u odnosu na skriptu.

Instalacija proverava kontekst `kubernetes-admin@cluster.local` i postojanje pipeline-a. Na upit za `lograph_metrics_writer` unesi lozinku iz prvog koraka. Unos je skriven. Skripta je smešta u Kubernetes Secret `lograph-monitor-db`. Ako Secret već postoji, koristi ga. Nemoj slati lozinku ili sadržaj Secret-a u četu.

Instalacija kreira i održava ConfigMap sa kodom, ServiceAccount, Role, RoleBinding i Deployment. Uloga dozvoljava listanje podova, čitanje njihovih logova i očitavanje resursa u celom namespace-u `numaflow-dev`. Kod bira podove za `lograph-trace` i čita samo log kontejnera `numa` na mapperu. Izvorne poruke ne čuva u bazi. Proveri da je ovaj opseg dozvoljen na fakultetskom klasteru.

Za pokretanje je potreban pristup slici `python:3.13-slim` i PyPI serverima iz inicijalizacionog kontejnera. Paketi su zaključani verzijama i SHA-256 vrednostima. Kolektor koristi Kubernetes API, Metrics API, PostgreSQL i Kafka broker `sentai-kafka-kafka-bootstrap.strimzi:9092`. Kafka pristup je podešen kao za postojeći pipeline. Potrebna su prava čitanja metapodataka za grupu `lograph-trace-v1` i temu `ml-input-logs`. Kolektor ne pristupa grupi kao potrošač, ne čita sadržaj poruka i ne menja offset.

## 3. Proveri da li stižu uzorci

Sačekaj dva do tri minuta da mapper objavi prvi broj poruka na čekanju. Pokreni

```bash
cd ~/lograph-monitoring/monitoring
sudo bash install.sh status
sudo bash install.sh check
```

`status` prikazuje stanje poda i poslednje rezultate. Očekuj `rows=1` i `issues=none`. `rows=0` je moguć ako već postoji uzorak za isti minut. `check` direktno proverava Kafka i Kubernetes metrike bez pristupa bazi i bez upisa. Izlazni kod 2 označava nepotpun uzorak.

U pgAdmin-u ili Grafana Explore pokreni `verify.sql`. Drugi upit prikazuje poslednje merenje grafa. Proveri da se vreme infrastrukturnog uzorka menja iz minuta u minut i da kolona **collection** prikazuje **OK**. Sam status poda `Running` ne dokazuje uspešan upis.

Ako nešto nedostaje, pogledaj dijagnostiku

```bash
sudo kubectl get pods -n numaflow-dev -l app=lograph-monitor
sudo kubectl logs -n numaflow-dev deployment/lograph-monitor -c dependencies --tail=15
sudo kubectl logs -n numaflow-dev deployment/lograph-monitor -c collector --tail=15
```

| Signal | Šta proveriti |
| --- | --- |
| Sample failed | Adresu baze, dostupnost iz poda, lozinku novog korisnika, privilegije i pravila pristupa PostgreSQL-u |
| kafka ili offsets | Pristup brokeru iz poda, naziv grupe i teme, dozvole i postojanje potvrđenog offseta za svaku particiju |
| pods, input_count ili mapper_count | Kubernetes prava i oznake podova. Očekuje se po jedan aktivan pod za in i lograph |
| pending | Da li kontejner numa ispisuje Pending messages Some(N) za particiju numaflow-dev-lograph-trace-lograph-0 u poslednjih 150 sekundi |
| resources | Dostupnost metrics.k8s.io i svežinu podataka za kontejner udf |
| retention | Da li postoji pogled expired_samples i da li uloga ima DELETE na njemu |
| graph | Pristup pogledu graph_snapshot i vreme izvršavanja upita |

## 4. Uvezi dashboard

U Grafani izaberi **Dashboards → New → Import** i učitaj `pipeline-monitoring-v2.1.grafana.json`. U polju **LoGraph PostgreSQL** odaberi isti izvor kao za V1. V2.1 ima poseban UID `elfak-pipeline-monitoring-v2-1`. Podrazumevani opseg je 12 sati, a osvežavanje je na 5 minuta. Status uživo se procenjuje u trenutku osvežavanja. Za novije podatke izaberi **Refresh**. Vremenski opseg menja istorijske upite.

- **Processing** prati vreme poslednjeg upisa u bazu. Posle jednog minuta bez upisa prikazuje kašnjenje, a posle pet minuta prekid upisa. I tih izvor može izazvati taj prikaz.
- **Kafka lag** je razlika krajnjih i potvrđenih offseta po particijama. **JetStream pending** je poslednji svež podatak iz Numaflow loga za jednu particiju mappera. Ako Kafka lag opada, a pending raste, deo posla se premešta u interni red.
- **Collector age** pokazuje vreme od poslednjeg sačuvanog uzorka. Posle tri minuta stare infrastrukturne vrednosti se više ne prikazuju kao aktuelne. Nepoznate vrednosti ostaju prazne. Proveri kolonu **Collection** u tabeli **Infrastructure**.
- **Restarts** se odnosi na trenutne podove. Zamena poda može da vrati brojač na nulu. CPU i memorija se odnose na kontejner udf.
- **Catch-up estimate** je okvirna procena iz trenda zbira Kafka lag i pending. Ti brojevi se mogu delimično preklapati. Potrebno je bar 45 validnih uzoraka u poslednjem satu, bez razmaka većih od tri minuta, uz sveže upise i aktivne potrošače. Dok red raste ili stagnira, procena ostaje prazna.
- Istorija infrastrukturnih metrika počinje od prvog upisa kolektora. Podaci o ranijim upisima i prekidima dolaze iz postojećih tabela. Dashboard ne šalje automatska obaveštenja.

## 5. Zaustavi i ponovo pokreni kolektor

Za pauzu samo monitoringa koristi

```bash
cd ~/lograph-monitoring/monitoring
sudo bash install.sh stop
```

Za nastavak ili ažuriranje koda ponovi komandu za instalaciju iz koraka 2. Postojeći Secret i sačuvana merenja ostaju. SQL pripremu ne ponavljaj.


## Lokalni testovi

U okruženju sa paketima psycopg, psycopg-binary i confluent-kafka iz `requirements.txt` pokreni `python -m unittest discover -s monitoring` iz korena repozitorijuma. Testovi koriste simulirane odgovore i ne zahtevaju pristup klasteru. Hash vrednosti u `requirements.txt` su za Linux kontejner sa Python-om 3.13.

Za proveru posle instalacije uporedi dve uzastopne vrednosti iz `verify.sql`. Očekuj novi uzorak infrastrukture svakog minuta i isti vremenski pečat snimka grafa do sledećeg merenja. U slučaju duže pauze kolektora, prva provera po nastavku odmah osvežava zastareli snimak.
