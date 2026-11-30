#!/bin/bash
cd "${0%/*/*}" # set the current directory to the one above this script
mvn -Dgroups=unit,local-integration test
